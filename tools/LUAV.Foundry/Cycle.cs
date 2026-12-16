using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace LUAV.Foundry;

/// <summary>Options for one verification cycle.</summary>
internal sealed record CycleOptions(string Configuration, string? Category, bool Force, bool All, bool SkipRuntime, TimeSpan Observe, bool SkipTelemetry = false, int TelemetrySeconds = 20, bool SkipInspection = false, bool SkipIntelligence = false);

/// <summary>
/// One verification cycle: detect changes, build what they affect, run tests, launch and check the
/// service, measure, record, and promote to last known-good only if everything passed.
/// </summary>
internal sealed class Cycle(string root)
{
    private readonly string _foundry = Path.Combine(root, ".foundry");

    public History History => new(Path.Combine(_foundry, "history"));

    public LastKnownGoodStore Lkg => new(Path.Combine(_foundry, "lkg"));

    private string LastCycleState => Path.Combine(_foundry, "state", "sources-last-cycle.json");

    // Change detection for builds is relative to the last snapshot whose build PASSED, so changes in a
    // failed cycle stay "affected" until they build; a later unrelated change cannot hide them.
    private string LastGoodBuildState => Path.Combine(_foundry, "state", "sources-last-good-build.json");

    /// <summary>Changes since the last successful build and the projects they affect.</summary>
    public (ChangeSet Changes, AffectedSet Affected, ProjectGraph Graph, SourceSnapshot Current) DetectChanges(bool all)
    {
        var current = ChangeDetector.Capture(root);
        var changes = ChangeDetector.Diff(LoadSnapshot(LastGoodBuildState), current);
        var graph = ProjectGraph.Load(root);
        var affected = all || changes.Initial ? new AffectedSet(true, [.. graph.Projects.Keys.Order(StringComparer.Ordinal)]) : graph.Affected(changes.All);
        return (changes, affected, graph, current);
    }

    /// <summary>True when sources differ from the snapshot taken at the end of the previous cycle.</summary>
    public bool ChangedSinceLastCycle(SourceSnapshot current) => ChangeDetector.Diff(LoadSnapshot(LastCycleState), current).Any;

    public async Task<CycleRecord?> RunAsync(CycleOptions o, CancellationToken ct)
    {
        var started = DateTimeOffset.UtcNow;
        var id = "cycle-" + started.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
        var (changes, affected, graph, current) = DetectChanges(o.All);
        if (!o.Force && !ChangedSinceLastCycle(current))
        {
            return null;
        }

        if (affected.Projects.Count == 0)
        {
            // Forced run with nothing changed since the last good build: verify everything (MSBuild is incremental).
            affected = new AffectedSet(true, [.. graph.Projects.Keys.Order(StringComparer.Ordinal)]);
        }

        Console.WriteLine($"── changes  {Describe(changes)}; affected: {(affected.All ? "all projects" : string.Join(", ", affected.Projects))}");

        // Build
        var targets = affected.All ? ["LUAV.slnx"] : graph.BuildRoots(affected).Select(p => graph.Projects[p].ProjectFile).ToList();
        var runs = new List<ProcessOutcome>();
        foreach (var target in targets)
        {
            Console.WriteLine($"── build    dotnet build {target} -c {o.Configuration}");
            var run = await ProcessRunner.RunAsync("dotnet", ["build", target, "-c", o.Configuration, "-nologo"], root, TimeSpan.FromMinutes(20), echo: false, ct).ConfigureAwait(false);
            runs.Add(run);
            if (run.ExitCode != 0)
            {
                break; // later targets would only repeat the failure
            }
        }

        var build = BuildOutput.Evaluate(targets, runs);
        Console.WriteLine($"   build    {build.Status} ({build.ErrorCount} errors, {build.WarningCount} warnings, {build.Seconds:F1}s)");
        if (build.Status == StepStatus.Passed)
        {
            SaveSnapshot(LastGoodBuildState, current);
        }

        // Tests: affected test projects first; if they pass, the remaining ones too, so a verified cycle has run every test.
        var tests = TestResult.NotRun();
        if (build.Status == StepStatus.Passed)
        {
            var allTests = graph.Projects.Values.Where(p => p.IsTest).OrderBy(p => p.Name, StringComparer.Ordinal).ToList();
            var affectedTests = allTests.Where(p => affected.All || affected.Projects.Contains(p.Name, StringComparer.OrdinalIgnoreCase)).ToList();
            var suites = new List<TestSuiteResult>();
            var resultsDir = Path.Combine(_foundry, "runs", id, "tests");
            foreach (var p in affectedTests)
            {
                Console.WriteLine($"── test     {p.Name}{(o.Category is null ? string.Empty : " [Category=" + o.Category + "]")}");
                suites.Add(await TestRunner.RunAsync(root, p, o.Configuration, o.Category, resultsDir, ct).ConfigureAwait(false));
            }

            if (suites.All(s => s.Status != StepStatus.Failed))
            {
                foreach (var p in allTests.Except(affectedTests))
                {
                    Console.WriteLine($"── test     {p.Name} (unaffected; run for completeness)");
                    suites.Add(await TestRunner.RunAsync(root, p, o.Configuration, o.Category, resultsDir, ct).ConfigureAwait(false) with { Affected = false });
                }
            }

            tests = TestResult.Combine(o.Category, suites);
            Console.WriteLine($"   tests    {tests.Status} (total {tests.Total}, passed {tests.Passed}, failed {tests.Failed}, skipped {tests.Skipped})");
        }

        // Runtime
        var runtime = RuntimeResult.NotRun(build.Status == StepStatus.Passed ? "Skipped by option." : "Build failed.");
        if (build.Status == StepStatus.Passed && !o.SkipRuntime)
        {
            Console.WriteLine($"── runtime  launching LUAV.Service (isolated data dir, observe {o.Observe.TotalSeconds:F0}s)");
            runtime = await RuntimeVerifier.RunAsync(root, o.Configuration, Path.Combine(_foundry, "runs", id, "runtime"), o.Observe, ct).ConfigureAwait(false);
            Console.WriteLine($"   runtime  {runtime.Status} (startup {runtime.StartupMs?.ToString(CultureInfo.InvariantCulture) ?? "-"} ms, health {runtime.OverallHealth ?? "-"})");
        }

        // Telemetry: every ETW sensor with controlled harmless actions (separate from service health).
        var telemetry = TelemetryResult.NotRun(build.Status == StepStatus.Passed ? "Skipped by option." : "Build failed.");
        if (build.Status == StepStatus.Passed && !o.SkipTelemetry)
        {
            Console.WriteLine($"── telemetry running all sensors{(Environment.IsPrivilegedProcess ? $" with controlled actions ({o.TelemetrySeconds}s)" : " (not elevated: availability check only)")}");
            telemetry = await TelemetryVerifier.RunAsync(root, o.Configuration, Path.Combine(_foundry, "runs", id, "telemetry"), o.TelemetrySeconds, ct).ConfigureAwait(false);
            Console.WriteLine($"   telemetry {telemetry.Status}{(telemetry.Problems.Count == 0 ? string.Empty : " — " + telemetry.Problems[0])}");
        }

        // Static inspection regression fixtures (harmless; engine and rule-set versions recorded).
        var inspection = InspectionStageResult.NotRun(build.Status == StepStatus.Passed ? "Skipped by option." : "Build failed.");
        if (build.Status == StepStatus.Passed && !o.SkipInspection)
        {
            Console.WriteLine("── inspection running static inspection fixtures");
            inspection = await InspectionVerifier.RunAsync(root, o.Configuration, Path.Combine(_foundry, "runs", id, "inspection"), ct).ConfigureAwait(false);
            Console.WriteLine($"   inspection {inspection.Status} ({inspection.Fixtures.Count(f => f.Verified && f.Passed)}/{inspection.Fixtures.Count(f => f.Verified)} verified fixtures passed; engine {inspection.EngineVersion ?? "-"})");
        }

        // Intelligence (M6): deterministic synthetic scenarios against the real engine and store. Not real-world accuracy.
        var intelligence = IntelligenceStageResult.NotRun(build.Status == StepStatus.Passed ? "Skipped by option." : "Build failed.");
        if (build.Status == StepStatus.Passed && !o.SkipIntelligence)
        {
            Console.WriteLine("── intelligence running correlation scenarios");
            intelligence = await IntelligenceVerifier.RunAsync(root, o.Configuration, Path.Combine(_foundry, "runs", id, "intelligence"), ct).ConfigureAwait(false);
            Console.WriteLine($"   intelligence {intelligence.Status} ({intelligence.Scenarios.Count(s => s.Passed)}/{intelligence.Scenarios.Count} scenarios; engine {intelligence.EngineVersion ?? "-"})");
        }

        var metrics = Metrics(build, tests, runtime, telemetry, inspection, intelligence);
        var (records, _) = History.Load();
        var regressions = RegressionDetector.Detect(metrics, records.Where(r => r.Verdict == Verdicts.Verified).Select(r => r.Metrics));
        var verdict = Verdicts.Decide(build, tests, runtime, o.Category, telemetry, inspection, intelligence);
        var failed = FailedChecks(build, tests, runtime, telemetry, inspection, intelligence);

        string? promoted = null;
        if (verdict == Verdicts.Verified)
        {
            var entry = Lkg.Promote(await Git.RevisionAsync(root, ct).ConfigureAwait(false), id, DateTimeOffset.UtcNow, new Dictionary<string, string>
            {
                ["LUAV.Service"] = Path.GetDirectoryName(RuntimeVerifier.ServiceExecutable(root, o.Configuration))!,
                ["LUAV.Desktop"] = Path.Combine(root, "src", "LUAV.Desktop", "bin", o.Configuration, "net10.0-windows"),
            });
            promoted = entry.Directory;
        }

        var record = new CycleRecord(
            id,
            started,
            Math.Round((DateTimeOffset.UtcNow - started).TotalSeconds, 1),
            await Git.RevisionAsync(root, ct).ConfigureAwait(false),
            o.Configuration,
            new EnvironmentInfo(RuntimeInformation.OSDescription, RuntimeInformation.FrameworkDescription, RuntimeInformation.OSArchitecture.ToString(), Environment.ProcessorCount, Environment.IsPrivilegedProcess),
            new ChangeSummary(changes.Initial, o.Force, changes.Added.Count, changes.Modified.Count, changes.Deleted.Count, [.. changes.All.Take(50)], affected.All, affected.Projects),
            build,
            tests,
            runtime,
            metrics,
            regressions,
            Capabilities(runtime, telemetry, inspection, intelligence),
            verdict,
            failed,
            promoted,
            telemetry,
            inspection,
            intelligence);
        History.Save(record);
        SaveSnapshot(LastCycleState, current);
        return record;
    }

    internal static IReadOnlyList<Metric> Metrics(BuildResult build, TestResult tests, RuntimeResult runtime, TelemetryResult? telemetry = null, InspectionStageResult? inspection = null, IntelligenceStageResult? intelligence = null)
    {
        var m = new List<Metric>();
        if (intelligence is { Status: StepStatus.Passed or StepStatus.Failed })
        {
            m.AddRange(intelligence.Measurements.Select(kv => new Metric(kv.Key, kv.Value, kv.Key.EndsWith("_ms", StringComparison.Ordinal) ? "ms" : kv.Key.EndsWith("_us", StringComparison.Ordinal) || kv.Key.EndsWith("_per_event", StringComparison.Ordinal) ? "us" : kv.Key.EndsWith("_mb", StringComparison.Ordinal) ? "MB" : kv.Key.EndsWith("_s", StringComparison.Ordinal) ? "s" : "count")));
        }

        if (telemetry is { Status: StepStatus.Passed or StepStatus.Failed, Elevated: true })
        {
            if (telemetry.StopMs is { } stop)
            {
                m.Add(new("telemetry.stop_ms", stop, "ms"));
            }

            if (telemetry.ProbeAvgCpuPercent is { } cpu)
            {
                m.Add(new("telemetry.probe_avg_cpu_percent", cpu, "%"));
            }

            if (telemetry.ProbePeakPrivateMb is { } mem)
            {
                m.Add(new("telemetry.probe_peak_private_mb", mem, "MB"));
            }
        }

        if (inspection is { Status: StepStatus.Passed or StepStatus.Failed })
        {
            foreach (var (name, value) in inspection.Measurements.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                m.Add(new(name, value, name.EndsWith("_ms", StringComparison.Ordinal) ? "ms" : name.EndsWith("_mbps", StringComparison.Ordinal) ? "MB/s" : name.EndsWith("_mb", StringComparison.Ordinal) ? "MB" : "s"));
            }

            m.Add(new("inspection.false_positives", inspection.FalsePositives, "count"));
            m.Add(new("inspection.missed_detections", inspection.MissedDetections, "count"));
        }

        if (build.Status != StepStatus.NotRun)
        {
            m.Add(new("build.seconds", Math.Round(build.Seconds, 2), "s"));
        }

        if (tests.Suites.Count > 0)
        {
            m.Add(new("tests.seconds", Math.Round(tests.Seconds, 2), "s"));
            m.Add(new("tests.total", tests.Total, "count"));
        }

        if (runtime.StartupMs is { } s)
        {
            m.Add(new("runtime.startup_ms", s, "ms"));
        }

        if (runtime.Performance is { } p)
        {
            m.Add(new("runtime.avg_cpu_percent", p.AvgCpuPercent, "%"));
            m.Add(new("runtime.peak_private_mb", p.PeakPrivateMb, "MB"));
            m.Add(new("runtime.peak_working_set_mb", p.PeakWorkingSetMb, "MB"));
            if (p.IoWriteKb is { } w)
            {
                m.Add(new("runtime.io_write_kb", w, "KB"));
            }

            if (p.IoReadKb is { } r)
            {
                m.Add(new("runtime.io_read_kb", r, "KB"));
            }
        }

        return m;
    }

    internal static IReadOnlyList<string> FailedChecks(BuildResult build, TestResult tests, RuntimeResult runtime, TelemetryResult? telemetry = null, InspectionStageResult? inspection = null, IntelligenceStageResult? intelligence = null)
    {
        var f = new List<string>();
        if (intelligence is { Status: StepStatus.Failed })
        {
            f.AddRange(intelligence.Problems.Select(p => "intelligence: " + p));
        }

        if (telemetry is { Status: StepStatus.Failed })
        {
            f.AddRange(telemetry.Problems.Select(p => "telemetry: " + p));
        }

        if (inspection is { Status: StepStatus.Failed })
        {
            f.AddRange(inspection.Problems.Where(p => !p.StartsWith("YARA-X not verified", StringComparison.Ordinal)).Select(p => "inspection: " + p));
        }

        if (build.Status == StepStatus.Failed)
        {
            f.Add($"build: {build.ErrorCount} error(s)" + (build.Note is null ? string.Empty : " — " + build.Note.Split('\n')[0]));
            f.AddRange(build.Diagnostics.Where(d => d.Severity == "error").Take(10)
                .Select(d => $"build: {d.Project ?? "?"}: {d.Code} {d.Message} ({Path.GetFileName(d.File ?? string.Empty)}:{d.Line})"));
        }

        foreach (var s in tests.Suites.Where(s => s.Status == StepStatus.Failed))
        {
            f.Add($"tests: {s.Project}: {s.Failed + s.Errors} failed" + (s.Note is null ? string.Empty : " — " + s.Note.Split('\n')[0]));
            f.AddRange(s.Failures.Take(10).Select(x => $"tests: {x.Test}: {x.Message.Split('\n')[0]}"));
        }

        if (runtime.Status == StepStatus.Failed)
        {
            f.AddRange(runtime.Problems.Select(p => "runtime: " + p));
        }

        return f;
    }

    internal static IReadOnlyList<CapabilityCheck> Capabilities(RuntimeResult runtime, TelemetryResult? telemetry = null, InspectionStageResult? inspection = null, IntelligenceStageResult? intelligence = null)
    {
        var sensors = runtime.Components.Where(c => c.Component.StartsWith("sensor:", StringComparison.Ordinal)).ToList();
        var t = telemetry ?? TelemetryResult.NotRun("Telemetry stage not run.");
        var i = inspection ?? InspectionStageResult.NotRun("Inspection stage not run.");
        var tStatus = t.Status switch { StepStatus.Passed => "Verified", StepStatus.Failed => "Failed", _ => "NotVerified" };
        return
        [
            new("Service health", runtime.Status switch { StepStatus.Passed => "Verified", StepStatus.Failed => "Failed", _ => "NotRun" },
                runtime.Status == StepStatus.NotRun ? string.Join("; ", runtime.Problems) : $"Overall {runtime.OverallHealth ?? "unknown"} from the launched process's own health report."),
            new("Sensor availability", sensors.Count == 0 ? "NotRun" : "Reported",
                sensors.Count == 0 ? "No sensor status received." : string.Join("; ", sensors.Select(s => $"{s.Component}={s.Status}"))),
            new("Protection capability", "NotProtecting", "Telemetry is correlated into alerts (M6) but nothing is blocked, contained or quarantined. A passing build or healthy service is not protection."),
            new("Telemetry collection (real events from controlled actions)", tStatus, t.Status == StepStatus.Passed
                ? string.Join("; ", t.Sensors.Select(s => $"{s.Id}: {s.Delivered} events")) + $"; {t.Exercise.Count(e => e.Observed)}/{t.Exercise.Count(e => e.Applicable)} controlled actions observed"
                : string.Join("; ", t.Problems)),
            new("Telemetry loss detection", t.Elevated ? tStatus : "NotVerified", t.Elevated
                ? $"Drops and provider loss counted per sensor: {string.Join("; ", t.Sensors.Select(s => $"{s.Id} dropped={s.Dropped} lost={s.Lost?.ToString(CultureInfo.InvariantCulture) ?? "n/a"}"))}. Loss degrades sensor health (unit-tested with scripted sessions)."
                : "Needs an elevated run; loss accounting is unit-tested with scripted sessions."),
            new("Graceful shutdown", t.StopMs is not null && t.Elevated ? tStatus : "NotVerified", t.StopMs is { } stop && t.Elevated
                ? $"All ETW sensors stopped cleanly in {stop.ToString(CultureInfo.InvariantCulture)} ms (sensor-level). Service process: {runtime.Shutdown}"
                : runtime.Shutdown),
            new("EICAR detection", Fixture(inspection, "eicar-in-memory"), "Static engine, in memory (on-disk EICAR is quarantined by Defender). Engine and rule-set versions in the inspection stage."),
            new("Static file inspection", i.Status switch { StepStatus.Passed => "Verified", StepStatus.Failed => "Failed", _ => "NotVerified" }, i.Status == StepStatus.NotRun
                ? string.Join("; ", i.Problems)
                : $"{i.Fixtures.Count(x => x.Verified && x.Passed)}/{i.Fixtures.Count(x => x.Verified)} verified fixtures passed (engine {i.EngineVersion}, rules {i.RuleSetVersion}); false positives {i.FalsePositives} and missed {i.MissedDetections} within this fixture set only, not real-world accuracy."),
            new("YARA-X scanning", i.YaraAvailable ? Fixture(inspection, "yara-match") : "NotVerified", i.YaraAvailable ? "Fixture rule match, non-match and rejected replacement checked." : "YARA-X library not installed; scanning reported unavailable, never simulated."),
            new("Authenticode verification", Fixture(inspection, "signature-tampered"), "WinVerifyTrust on a signed binary and a tampered copy."),
            new("Behavioural detection (synthetic scenarios)", (intelligence?.Status) switch { StepStatus.Passed => "Verified", StepStatus.Failed => "Failed", _ => "NotVerified" },
                intelligence is null || intelligence.Status == StepStatus.NotRun ? "Intelligence stage not run." : $"{intelligence.Scenarios.Count(s => s.Passed)}/{intelligence.Scenarios.Count} deterministic scenarios (engine {intelligence.EngineVersion}); false positives {intelligence.FalsePositives}, missed {intelligence.Missed} within this fixture set only, not real-world accuracy."),
            new("Quarantine", "NotImplemented", "Planned (roadmap M7)."),
            new("Restoration", "NotImplemented", "Planned (roadmap M7)."),
            new("Ransomware detection (harmless fixtures)", "NotImplemented", "Planned (roadmap M8). Foundry will never run real malware."),
        ];
    }

    private static string Fixture(InspectionStageResult? inspection, string name) =>
        inspection?.Fixtures.FirstOrDefault(f => f.Name == name) is { Verified: true } f ? (f.Passed ? "Verified" : "Failed") : "NotVerified";

    private static string Describe(ChangeSet c) =>
        c.Initial ? "initial snapshot" : $"{c.Added.Count} added, {c.Modified.Count} modified, {c.Deleted.Count} deleted since last successful build";

    private static SourceSnapshot? LoadSnapshot(string path)
    {
        try
        {
            return File.Exists(path) ? JsonSerializer.Deserialize(File.ReadAllText(path), FoundryJson.Default.SourceSnapshot) : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static void SaveSnapshot(string path, SourceSnapshot snapshot)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(snapshot, FoundryJson.Default.SourceSnapshot));
        File.Move(temp, path, overwrite: true);
    }
}

/// <summary>Cycle verdicts.</summary>
internal static class Verdicts
{
    public const string Verified = "Verified";
    public const string Failed = "Failed";
    public const string Partial = "PassedPartial";

    /// <summary>
    /// Verified only when the build passed, a full (uncategorised) test run passed with at least one test,
    /// and the launched service passed its runtime checks. Anything less is not eligible for last known-good.
    /// </summary>
    public static string Decide(BuildResult build, TestResult tests, RuntimeResult runtime, string? category, TelemetryResult? telemetry = null, InspectionStageResult? inspection = null, IntelligenceStageResult? intelligence = null)
    {
        // A telemetry regression (sensor did not start, missed its controlled action, lost events, did not stop) fails
        // the cycle. Telemetry that could not be verified (not elevated) does not block: it is recorded as NotVerified.
        if (build.Status != StepStatus.Passed || tests.Status == StepStatus.Failed || runtime.Status == StepStatus.Failed || telemetry?.Status == StepStatus.Failed || inspection?.Status == StepStatus.Failed || intelligence?.Status == StepStatus.Failed)
        {
            return Failed;
        }

        return category is null && tests.Status == StepStatus.Passed && runtime.Status == StepStatus.Passed ? Verified : Partial;
    }
}

/// <summary>Source revision lookup.</summary>
internal static class Git
{
    /// <summary>Short commit id, with <c>+dirty</c> when tracked files differ from it.</summary>
    public static async Task<string> RevisionAsync(string root, CancellationToken ct)
    {
        var head = await ProcessRunner.RunAsync("git", ["rev-parse", "--short", "HEAD"], root, TimeSpan.FromSeconds(30), false, ct).ConfigureAwait(false);
        if (head.ExitCode != 0)
        {
            return "unknown";
        }

        var status = await ProcessRunner.RunAsync("git", ["status", "--porcelain"], root, TimeSpan.FromSeconds(30), false, ct).ConfigureAwait(false);
        return head.Output.Trim() + (status.ExitCode == 0 && status.Output.Trim().Length > 0 ? "+dirty" : string.Empty);
    }
}