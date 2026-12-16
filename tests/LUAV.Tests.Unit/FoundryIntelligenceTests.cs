using System.Text.Json;

using LUAV.Foundry;

using TestResult = LUAV.Foundry.TestResult;

namespace LUAV.Tests.Unit;

[Trait("Category", "Unit")]
public sealed class FoundryIntelligenceTests
{
    private static string Report(bool passed = true, int falsePositives = 0) => $$"""
        {
          "engineVersion": "luav-intel/1",
          "scenarios": [
            { "name": "B-ancestry", "passed": {{(passed ? "true" : "false")}}, "expected": ["lineage.unusual-parent"], "actual": [{{(passed ? "\"lineage.unusual-parent\"" : "")}}], "detail": "d", "milliseconds": 8.9, "falsePositives": 0, "missed": {{(passed ? 0 : 1)}} }
          ],
          "falsePositives": {{falsePositives}}, "missed": {{(passed ? 0 : 1)}},
          "eventsPerSecond": 99000, "microsPerEvent": 8.1, "treeQueryMicros": 8.7, "alertWriteMs": 2.0, "peakWorkingSetMb": 186, "cpuSeconds": 2.1
        }
        """;

    private static IntelligenceStageResult Eval(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return IntelligenceVerifier.Evaluate(doc.RootElement, null);
    }

    [Fact]
    public void Passing_scenarios_record_engine_version_and_measurements()
    {
        var r = Eval(Report());
        Assert.Equal(StepStatus.Passed, r.Status);
        Assert.Equal("luav-intel/1", r.EngineVersion);
        Assert.Equal(99000, r.Measurements["intel.events_per_s"]);
        Assert.Contains(Cycle.Metrics(BuildResult.NotRun("x"), TestResult.NotRun(), RuntimeResult.NotRun("x"), intelligence: r), m => m.Name == "intel.alert_write_ms");
    }

    [Fact]
    public void A_missed_scenario_or_false_positive_fails_the_cycle()
    {
        var ok = BuildOutput.Evaluate(["x"], [new ProcessOutcome(0, string.Empty, 1, false, null)]);
        var passing = TestResult.Combine(null, [TestRunner.Parse("A", "<assemblies><assembly total=\"1\" passed=\"1\" failed=\"0\" skipped=\"0\" errors=\"0\" time=\"0\" /></assemblies>", 0)]);
        var healthy = new RuntimeResult(StepStatus.Passed, "x", 1, 100, false, null, "1", "Unavailable", [], [], [], null, "forced");
        var missed = Eval(Report(passed: false));
        Assert.Equal(StepStatus.Failed, missed.Status);
        Assert.Contains("B-ancestry", missed.Problems[0], StringComparison.Ordinal);
        Assert.Equal(Verdicts.Failed, Verdicts.Decide(ok, passing, healthy, null, intelligence: missed));
        Assert.Equal(StepStatus.Failed, Eval(Report(falsePositives: 1)).Status);
        Assert.Equal(Verdicts.Verified, Verdicts.Decide(ok, passing, healthy, null, intelligence: Eval(Report())));
    }
}