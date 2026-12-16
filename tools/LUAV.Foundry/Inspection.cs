using System.Globalization;
using System.Text.Json;

namespace LUAV.Foundry;

/// <summary>One fixture's expected and actual outcome, as the probe recorded it.</summary>
internal sealed record FixtureResult(string Name, string Expected, string Actual, bool Passed, bool Verified, double Milliseconds, string Detail);

/// <summary>Static inspection regression stage (harmless fixtures through the real engine, via LUAV.Probe).</summary>
internal sealed record InspectionStageResult(
    StepStatus Status,
    string? EngineVersion,
    string? RuleSetVersion,
    bool YaraAvailable,
    IReadOnlyList<FixtureResult> Fixtures,
    int FalsePositives,
    int MissedDetections,
    int InspectionFailures,
    int RuleLoadFailures,
    IReadOnlyDictionary<string, double> Measurements,
    IReadOnlyList<string> Problems,
    string? ReportPath)
{
    public static InspectionStageResult NotRun(string reason) => new(StepStatus.NotRun, null, null, false, [], 0, 0, 0, 0, new Dictionary<string, double>(), [reason], null);
}

/// <summary>Runs <c>LUAV.Probe inspect-fixtures</c> and evaluates its report.</summary>
internal static class InspectionVerifier
{
    /// <summary>Where a separately downloaded, hash-verified YARA-X library is expected (never committed).</summary>
    public static string YaraLibrary(string root) => Path.Combine(root, "third_party", "yara-x", "yara_x_capi.dll");

    public static async Task<InspectionStageResult> RunAsync(string root, string configuration, string runDirectory, CancellationToken ct)
    {
        var exe = TelemetryVerifier.ProbeExecutable(root, configuration);
        if (!File.Exists(exe))
        {
            return InspectionStageResult.NotRun($"Probe not built: {exe}");
        }

        Directory.CreateDirectory(runDirectory);
        var report = Path.Combine(runDirectory, "inspection.json");
        var args = new List<string> { "inspect-fixtures", "--report", report, "--yara-rules", Path.Combine(root, "rules", "yara") };
        if (File.Exists(YaraLibrary(root)))
        {
            args.AddRange(["--yara-lib", YaraLibrary(root)]);
        }

        var run = await ProcessRunner.RunAsync(exe, args, root, TimeSpan.FromMinutes(5), echo: false, ct).ConfigureAwait(false);
        await File.WriteAllTextAsync(Path.Combine(runDirectory, "inspection.log"), run.Output, ct).ConfigureAwait(false);
        if (!File.Exists(report))
        {
            return new InspectionStageResult(StepStatus.Failed, null, null, false, [], 0, 0, 0, 0, new Dictionary<string, double>(),
                [$"Fixture run did not produce a report (exit {run.ExitCode?.ToString(CultureInfo.InvariantCulture) ?? "none"}{(run.TimedOut ? ", timed out" : string.Empty)})."], null);
        }

        try
        {
            using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(report, ct).ConfigureAwait(false));
            return Evaluate(doc.RootElement, report);
        }
        catch (JsonException ex)
        {
            return new InspectionStageResult(StepStatus.Failed, null, null, false, [], 0, 0, 0, 0, new Dictionary<string, double>(), [$"Fixture report unreadable: {ex.Message}"], report);
        }
    }

    /// <summary>Evaluates a fixture report. Any verified fixture that did not get its expected outcome fails the stage.</summary>
    internal static InspectionStageResult Evaluate(JsonElement r, string? reportPath)
    {
        var fixtures = r.GetProperty("fixtures").EnumerateArray().Select(f => new FixtureResult(
            f.GetProperty("name").GetString()!, f.GetProperty("expected").GetString()!, f.GetProperty("actual").GetString()!,
            f.GetProperty("passed").GetBoolean(), f.GetProperty("verified").GetBoolean(), f.GetProperty("milliseconds").GetDouble(), f.GetProperty("detail").GetString()!)).ToList();
        var problems = fixtures.Where(f => f.Verified && !f.Passed).Select(f => $"{f.Name}: expected {f.Expected}, got {f.Actual} ({f.Detail})").ToList();
        var measurements = new Dictionary<string, double>();
        foreach (var (key, name, unit) in new[]
        {
            ("sha256MBps", "inspection.sha256_mbps", "MB/s"), ("sha512MBps", "inspection.sha512_mbps", "MB/s"), ("peInspectMs", "inspection.pe_inspect_ms", "ms"),
            ("signatureVerifyMs", "inspection.signature_verify_ms", "ms"), ("yaraMBps", "inspection.yara_mbps", "MB/s"), ("cancellationMs", "inspection.cancel_ms", "ms"),
            ("peakWorkingSetMb", "inspection.probe_peak_ws_mb", "MB"), ("cpuSeconds", "inspection.probe_cpu_s", "s"),
        })
        {
            _ = unit;
            if (r.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number)
            {
                measurements[name] = v.GetDouble();
            }
        }

        var fp = r.GetProperty("falsePositives").GetInt32();
        var missed = r.GetProperty("missedDetections").GetInt32();
        var failures = r.GetProperty("inspectionFailures").GetInt32();
        var ruleLoad = r.GetProperty("ruleLoadFailures").GetInt32();
        var yara = r.GetProperty("yaraAvailable").GetBoolean();
        if (!yara)
        {
            problems.Add("YARA-X not verified: " + (r.TryGetProperty("yaraUnavailableReason", out var why) ? why.GetString() : "unavailable"));
        }

        var status = fixtures.Any(f => f.Verified && !f.Passed) || fp > 0 || missed > 0 || failures > 0 ? StepStatus.Failed : StepStatus.Passed;
        return new InspectionStageResult(status, r.GetProperty("engineVersion").GetString(), r.GetProperty("ruleSetVersion").GetString(), yara, fixtures, fp, missed, failures, ruleLoad,
            measurements, problems, reportPath);
    }
}