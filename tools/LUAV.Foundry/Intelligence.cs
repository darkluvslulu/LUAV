using System.Globalization;
using System.Text.Json;

namespace LUAV.Foundry;

internal sealed record IntelScenarioResult(string Name, bool Passed, IReadOnlyList<string> Expected, IReadOnlyList<string> Actual, string Detail, double Milliseconds);

/// <summary>M6 intelligence stage: the deterministic scenario set run by the probe against the real engine and SQLite store.</summary>
internal sealed record IntelligenceStageResult(
    StepStatus Status,
    string? EngineVersion,
    IReadOnlyList<IntelScenarioResult> Scenarios,
    int FalsePositives,
    int Missed,
    IReadOnlyDictionary<string, double> Measurements,
    IReadOnlyList<string> Problems,
    string? ReportPath)
{
    public static IntelligenceStageResult NotRun(string reason) => new(StepStatus.NotRun, null, [], 0, 0, new Dictionary<string, double>(), [reason], null);
}

internal static class IntelligenceVerifier
{
    public static async Task<IntelligenceStageResult> RunAsync(string root, string configuration, string runDirectory, CancellationToken ct)
    {
        var exe = TelemetryVerifier.ProbeExecutable(root, configuration);
        if (!File.Exists(exe))
        {
            return IntelligenceStageResult.NotRun($"Probe not built: {exe}");
        }

        Directory.CreateDirectory(runDirectory);
        var report = Path.Combine(runDirectory, "intelligence.json");
        var run = await ProcessRunner.RunAsync(exe, ["intel-scenarios", "--report", report], root, TimeSpan.FromMinutes(5), echo: false, ct).ConfigureAwait(false);
        await File.WriteAllTextAsync(Path.Combine(runDirectory, "intelligence.log"), run.Output, ct).ConfigureAwait(false);
        if (!File.Exists(report))
        {
            return new IntelligenceStageResult(StepStatus.Failed, null, [], 0, 0, new Dictionary<string, double>(),
                [$"Scenario run did not produce a report (exit {run.ExitCode?.ToString(CultureInfo.InvariantCulture) ?? "none"}{(run.TimedOut ? ", timed out" : string.Empty)})."], null);
        }

        try
        {
            using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(report, ct).ConfigureAwait(false));
            return Evaluate(doc.RootElement, report);
        }
        catch (JsonException ex)
        {
            return new IntelligenceStageResult(StepStatus.Failed, null, [], 0, 0, new Dictionary<string, double>(), [$"Scenario report unreadable: {ex.Message}"], report);
        }
    }

    internal static IntelligenceStageResult Evaluate(JsonElement r, string? reportPath)
    {
        static List<string> Strings(JsonElement e) => [.. e.EnumerateArray().Select(x => x.GetString()!)];
        var scenarios = r.GetProperty("scenarios").EnumerateArray().Select(s => new IntelScenarioResult(
            s.GetProperty("name").GetString()!, s.GetProperty("passed").GetBoolean(), Strings(s.GetProperty("expected")), Strings(s.GetProperty("actual")),
            s.GetProperty("detail").GetString()!, s.GetProperty("milliseconds").GetDouble())).ToList();
        var problems = scenarios.Where(s => !s.Passed)
            .Select(s => $"{s.Name}: expected [{string.Join(", ", s.Expected)}], got [{string.Join(", ", s.Actual)}] ({s.Detail})").ToList();
        var measurements = new Dictionary<string, double>();
        foreach (var (key, name) in new[]
        {
            ("eventsPerSecond", "intel.events_per_s"), ("microsPerEvent", "intel.us_per_event"), ("treeQueryMicros", "intel.tree_query_us"),
            ("alertWriteMs", "intel.alert_write_ms"), ("peakWorkingSetMb", "intel.probe_peak_ws_mb"), ("cpuSeconds", "intel.probe_cpu_s"),
        })
        {
            if (r.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number)
            {
                measurements[name] = v.GetDouble();
            }
        }

        var fp = r.GetProperty("falsePositives").GetInt32();
        var missed = r.GetProperty("missed").GetInt32();
        if (scenarios.Count == 0)
        {
            problems.Add("No scenarios ran.");
        }

        var status = problems.Count > 0 || fp > 0 || missed > 0 ? StepStatus.Failed : StepStatus.Passed;
        return new IntelligenceStageResult(status, r.GetProperty("engineVersion").GetString(), scenarios, fp, missed, measurements, problems, reportPath);
    }
}