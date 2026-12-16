using System.Text.Json;

using LUAV.Foundry;

namespace LUAV.Tests.Unit;

[Trait("Category", "Unit")]
public sealed class FoundryInspectionTests
{
    private static string Report(bool passed = true, bool yara = false, int falsePositives = 0) => $$"""
        {
          "engineVersion": "luav-static/1 (1.0.0)", "ruleSetVersion": "rules-1;hashes-1;yara-unavailable",
          "yaraAvailable": {{(yara ? "true" : "false")}}, "yaraUnavailableReason": "YARA-X library not installed",
          "fixtures": [
            { "name": "clean-pe", "expected": "Clean", "actual": "{{(passed ? "Clean" : "Suspicious")}}", "passed": {{(passed ? "true" : "false")}}, "verified": true, "milliseconds": 3.1, "detail": "d", "detections": [] },
            { "name": "yara-match", "expected": "-", "actual": "-", "passed": false, "verified": false, "milliseconds": 0, "detail": "unavailable", "detections": [] }
          ],
          "falsePositives": {{falsePositives}}, "missedDetections": 0, "inspectionFailures": 0, "ruleLoadFailures": 0,
          "sha256MBps": 450, "sha512MBps": 500, "peInspectMs": 3.7, "signatureVerifyMs": 4.4, "yaraMBps": null, "cancellationMs": 3.6, "peakWorkingSetMb": 190, "cpuSeconds": 1.6
        }
        """;

    private static InspectionStageResult Eval(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return InspectionVerifier.Evaluate(doc.RootElement, null);
    }

    [Fact]
    public void Passing_fixtures_pass_and_unverified_yara_is_reported_not_failed()
    {
        var r = Eval(Report());
        Assert.Equal(StepStatus.Passed, r.Status);
        Assert.Equal("luav-static/1 (1.0.0)", r.EngineVersion);
        Assert.Contains(r.Problems, p => p.StartsWith("YARA-X not verified", StringComparison.Ordinal));
        Assert.Equal(3.7, r.Measurements["inspection.pe_inspect_ms"]);
        Assert.False(r.Measurements.ContainsKey("inspection.yara_mbps"));
    }

    [Fact]
    public void A_verified_fixture_with_the_wrong_outcome_fails_the_stage_and_the_cycle()
    {
        var r = Eval(Report(passed: false));
        Assert.Equal(StepStatus.Failed, r.Status);
        Assert.Contains(r.Problems, p => p.StartsWith("clean-pe: expected Clean, got Suspicious", StringComparison.Ordinal));
        Assert.Contains(Cycle.FailedChecks(BuildResult.NotRun("x"), LUAV.Foundry.TestResult.NotRun(), RuntimeResult.NotRun("x"), null, r), f => f.StartsWith("inspection: clean-pe", StringComparison.Ordinal));
    }

    [Fact]
    public void Measurements_become_cycle_metrics_in_a_stable_order()
    {
        var metrics = Cycle.Metrics(BuildResult.NotRun("x"), LUAV.Foundry.TestResult.NotRun(), RuntimeResult.NotRun("x"), null, Eval(Report()));
        var names = metrics.Select(m => m.Name).Where(n => n.StartsWith("inspection.", StringComparison.Ordinal)).ToList();
        Assert.Equal(names.Where(n => !n.EndsWith("_positives", StringComparison.Ordinal) && !n.EndsWith("_detections", StringComparison.Ordinal)).Order(StringComparer.Ordinal), names.Take(names.Count - 2));
        Assert.Equal("MB/s", metrics.Single(m => m.Name == "inspection.sha256_mbps").Unit);
        Assert.Equal(0, metrics.Single(m => m.Name == "inspection.false_positives").Value);
    }

    [Fact]
    public void False_positives_fail_the_stage() => Assert.Equal(StepStatus.Failed, Eval(Report(falsePositives: 1)).Status);

    [Fact]
    public void Capabilities_reflect_fixture_results_and_versions()
    {
        var caps = Cycle.Capabilities(RuntimeResult.NotRun("x"), null, Eval(Report()));
        Assert.Equal("Verified", caps.Single(c => c.Name == "Static file inspection").Status);
        Assert.Equal("NotVerified", caps.Single(c => c.Name == "YARA-X scanning").Status);
        Assert.Contains("not real-world accuracy", caps.Single(c => c.Name == "Static file inspection").Detail, StringComparison.Ordinal);
    }
}