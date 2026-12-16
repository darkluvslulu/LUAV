using System.Globalization;
using System.Text.Json;

namespace LUAV.Foundry;

/// <summary>One sensor's outcome in a telemetry verification run (from the probe's report).</summary>
internal sealed record SensorRun(
    string Id,
    bool Started,
    double? MsToRunning,
    string FinalState,
    long Delivered,
    long Dropped,
    long? Lost,
    long Rejected,
    long Filtered,
    string? LastRejectReason,
    string? Reason);

/// <summary>One harmless controlled action and whether its sensor observed it.</summary>
internal sealed record ExerciseResult(string Sensor, string Name, bool Applicable, bool Observed, string? Evidence);

/// <summary>Result of running every telemetry provider with controlled actions.</summary>
internal sealed record TelemetryResult(
    StepStatus Status,
    bool Elevated,
    IReadOnlyList<SensorRun> Sensors,
    IReadOnlyList<ExerciseResult> Exercise,
    double? StopMs,
    double? ProbeAvgCpuPercent,
    double? ProbePeakPrivateMb,
    IReadOnlyList<string> Problems,
    string? ReportPath)
{
    public static TelemetryResult NotRun(string reason) => new(StepStatus.NotRun, false, [], [], null, null, null, [reason], null);
}

/// <summary>
/// Runs LUAV.Probe against every ETW sensor (its own session names, so an installed service is not disturbed),
/// performs harmless controlled actions, and evaluates the report. Pure evaluation is in <see cref="Evaluate"/>.
/// </summary>
internal static class TelemetryVerifier
{
    /// <summary>Clean stop of all sessions must finish within this (generous: it is normally tens of ms).</summary>
    public static readonly TimeSpan MaxStop = TimeSpan.FromSeconds(10);

    public static string ProbeExecutable(string root, string configuration) =>
        Path.Combine(root, "tools", "LUAV.Probe", "bin", configuration, "net10.0-windows", "LUAV.Probe.exe");

    public static async Task<TelemetryResult> RunAsync(string root, string configuration, string runDirectory, int seconds, CancellationToken ct)
    {
        var exe = ProbeExecutable(root, configuration);
        if (!File.Exists(exe))
        {
            return TelemetryResult.NotRun($"Probe not built: {exe}");
        }

        Directory.CreateDirectory(runDirectory);
        var report = Path.Combine(runDirectory, "telemetry.json");
        var elevated = Environment.IsPrivilegedProcess;
        // Without elevation the sensors cannot start; a short run still checks they say so honestly.
        var args = new List<string> { (elevated ? seconds : 3).ToString(CultureInfo.InvariantCulture), "--sensors", "all", "--quiet", "--report", report };
        if (elevated)
        {
            args.Add("--exercise");
        }

        var run = await ProcessRunner.RunAsync(exe, args, root, TimeSpan.FromSeconds(seconds + 60), echo: false, ct).ConfigureAwait(false);
        await File.WriteAllTextAsync(Path.Combine(runDirectory, "telemetry.log"), run.Output, ct).ConfigureAwait(false);
        if (run.ExitCode != 0 || !File.Exists(report))
        {
            return new TelemetryResult(StepStatus.Failed, elevated, [], [], null, null, null,
                [$"Probe did not complete (exit {run.ExitCode?.ToString(CultureInfo.InvariantCulture) ?? "none"}{(run.TimedOut ? ", timed out" : string.Empty)}{(run.StartError is null ? string.Empty : ", " + run.StartError)})."], null);
        }

        try
        {
            using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(report, ct).ConfigureAwait(false));
            return Evaluate(doc.RootElement, report);
        }
        catch (JsonException ex)
        {
            return new TelemetryResult(StepStatus.Failed, elevated, [], [], null, null, null, [$"Probe report unreadable: {ex.Message}"], report);
        }
    }

    /// <summary>Evaluates a probe report (schema luav.probe.sensors/1).</summary>
    internal static TelemetryResult Evaluate(JsonElement r, string? reportPath)
    {
        var elevated = r.GetProperty("elevated").GetBoolean();
        var sensors = r.GetProperty("sensors").EnumerateArray().Select(s =>
        {
            var m = s.GetProperty("metrics");
            return new SensorRun(
                s.GetProperty("id").GetString()!,
                s.GetProperty("started").GetBoolean(),
                s.GetProperty("msToRunning").ValueKind == JsonValueKind.Number ? s.GetProperty("msToRunning").GetDouble() : null,
                s.GetProperty("finalState").GetString()!,
                m.GetProperty("Delivered").GetInt64(),
                m.GetProperty("Dropped").GetInt64(),
                m.GetProperty("Lost").ValueKind == JsonValueKind.Number ? m.GetProperty("Lost").GetInt64() : null,
                m.GetProperty("Rejected").GetInt64(),
                m.TryGetProperty("Filtered", out var f) ? f.GetInt64() : 0,
                m.GetProperty("LastRejectReason").GetString(),
                s.GetProperty("reason").GetString());
        }).ToList();
        var exercise = r.TryGetProperty("exercise", out var ex) && ex.ValueKind == JsonValueKind.Array
            ? ex.EnumerateArray().Select(e => new ExerciseResult(
                e.GetProperty("Sensor").GetString()!,
                e.GetProperty("Name").GetString()!,
                e.GetProperty("Applicable").GetBoolean(),
                e.GetProperty("Observed").GetBoolean(),
                e.GetProperty("Evidence").GetString())).ToList()
            : [];
        double? stopMs = r.TryGetProperty("stopMs", out var st) && st.ValueKind == JsonValueKind.Number ? st.GetDouble() : null;
        double? cpu = null, mem = null;
        if (r.TryGetProperty("probeProcess", out var pp) && pp.ValueKind == JsonValueKind.Object)
        {
            cpu = pp.GetProperty("avgCpuPercent").GetDouble();
            mem = pp.GetProperty("peakPrivateMb").GetDouble();
        }

        var problems = new List<string>();
        StepStatus status;
        if (!elevated)
        {
            // Honesty check: nothing may claim to run without the rights it needs.
            foreach (var s in sensors.Where(s => s.Started || s.FinalState != "Unavailable"))
            {
                problems.Add($"{s.Id}: reported {s.FinalState} without administrator rights (expected Unavailable).");
            }

            status = problems.Count == 0 ? StepStatus.NotRun : StepStatus.Failed;
            if (status == StepStatus.NotRun)
            {
                problems.Add("Not verified: kernel ETW sensors need administrator rights. Every sensor correctly reported Unavailable. Run Foundry elevated to verify telemetry.");
            }
        }
        else
        {
            foreach (var s in sensors)
            {
                if (!s.Started)
                {
                    problems.Add($"{s.Id}: did not start ({s.FinalState}: {s.Reason}).");
                }

                if (s.FinalState != "Stopped")
                {
                    problems.Add($"{s.Id}: ended {s.FinalState} instead of Stopped ({s.Reason}).");
                }

                if (s.Dropped > 0 || s.Lost is > 0)
                {
                    problems.Add($"{s.Id}: lost events (dropped {s.Dropped}, provider-lost {s.Lost}).");
                }
            }

            foreach (var e in exercise.Where(e => e.Applicable && !e.Observed))
            {
                problems.Add($"{e.Sensor}: did not observe controlled action \"{e.Name}\".");
            }

            if (stopMs is { } ms && ms > MaxStop.TotalMilliseconds)
            {
                problems.Add($"Clean stop took {ms} ms (limit {MaxStop.TotalMilliseconds} ms).");
            }

            status = problems.Count == 0 ? StepStatus.Passed : StepStatus.Failed;
        }

        return new TelemetryResult(status, elevated, sensors, exercise, stopMs, cpu, mem, problems, reportPath);
    }
}