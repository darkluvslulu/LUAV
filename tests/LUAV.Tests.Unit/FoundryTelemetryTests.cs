using System.Text.Json;

using LUAV.Foundry;

using TestResult = LUAV.Foundry.TestResult;

namespace LUAV.Tests.Unit;

[Trait("Category", "Unit")]
public sealed class FoundryTelemetryTests
{
    private static readonly string[] Ids = ["etw.kernel-process", "etw.kernel-image", "etw.kernel-file", "etw.kernel-registry", "etw.kernel-network"];

    private static TelemetryResult Eval(
        bool elevated,
        string finalState = "Stopped",
        bool started = true,
        long dropped = 0,
        long? lost = 0,
        bool missOne = false,
        double stopMs = 12)
    {
        var report = new
        {
            schema = "luav.probe.sensors/1",
            elevated,
            stopMs,
            sensors = Ids.Select(id => new
            {
                id,
                started,
                msToRunning = started ? 200.0 : (double?)null,
                finalState,
                reason = finalState == "Stopped" ? "Stopped." : "x",
                metrics = new { Delivered = 10L, Dropped = dropped, Lost = lost, Rejected = 0L, LastRejectReason = (string?)null, Filtered = 0L },
            }),
            exercise = elevated
                ? Ids.Select((id, i) => new { Sensor = id, Name = "action " + i, Applicable = true, Observed = !(missOne && i == 2), Evidence = (string?)"e" }).ToArray()
                : null,
            probeProcess = new { avgCpuPercent = 0.4, peakPrivateMb = 33.0 },
        };
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(report));
        return TelemetryVerifier.Evaluate(doc.RootElement, null);
    }

    [Fact]
    public void Elevated_run_with_every_action_observed_and_no_loss_passes()
    {
        var t = Eval(elevated: true);
        Assert.Equal(StepStatus.Passed, t.Status);
        Assert.Empty(t.Problems);
        Assert.Equal(5, t.Sensors.Count);
        Assert.Equal(12, t.StopMs);
    }

    [Fact]
    public void A_missed_controlled_action_fails_and_is_named()
    {
        var t = Eval(elevated: true, missOne: true);
        Assert.Equal(StepStatus.Failed, t.Status);
        Assert.Contains(t.Problems, p => p.Contains("etw.kernel-file", StringComparison.Ordinal) && p.Contains("action 2", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(3L, 0L)]
    [InlineData(0L, 7L)]
    public void Lost_events_fail_the_run(long dropped, long lost)
    {
        var t = Eval(elevated: true, dropped: dropped, lost: lost);
        Assert.Equal(StepStatus.Failed, t.Status);
        Assert.All(t.Problems, p => Assert.Contains("lost events", p, StringComparison.Ordinal));
    }

    [Fact]
    public void A_sensor_that_did_not_stop_cleanly_fails()
    {
        var t = Eval(elevated: true, finalState: "Failed");
        Assert.Equal(StepStatus.Failed, t.Status);
        Assert.Contains(t.Problems, p => p.Contains("ended Failed instead of Stopped", StringComparison.Ordinal));
    }

    [Fact]
    public void Slow_stop_fails()
    {
        var t = Eval(elevated: true, stopMs: 15_000);
        Assert.Contains(t.Problems, p => p.StartsWith("Clean stop took", StringComparison.Ordinal));
    }

    [Fact]
    public void Not_elevated_with_honest_unavailable_is_not_verified_rather_than_passed()
    {
        var t = Eval(elevated: false, finalState: "Unavailable", started: false, lost: null);
        Assert.Equal(StepStatus.NotRun, t.Status);
        Assert.Contains(t.Problems, p => p.StartsWith("Not verified", StringComparison.Ordinal));
    }

    [Fact]
    public void Not_elevated_but_claiming_to_run_is_a_failure()
    {
        var t = Eval(elevated: false, finalState: "Stopped", started: true);
        Assert.Equal(StepStatus.Failed, t.Status);
        Assert.Contains(t.Problems, p => p.Contains("without administrator rights", StringComparison.Ordinal));
    }

    [Fact]
    public void Telemetry_failure_fails_the_cycle_but_unverifiable_telemetry_does_not_block()
    {
        var ok = BuildOutput.Evaluate(["x"], [new ProcessOutcome(0, string.Empty, 1, false, null)]);
        var passing = TestResult.Combine(null, [TestRunner.Parse("A", "<assemblies><assembly total=\"1\" passed=\"1\" failed=\"0\" skipped=\"0\" errors=\"0\" time=\"0\" /></assemblies>", 0)]);
        var healthy = new RuntimeResult(StepStatus.Passed, "x", 1, 100, false, null, "1", "Unavailable", [], [], [], null, "forced");

        Assert.Equal(Verdicts.Failed, Verdicts.Decide(ok, passing, healthy, null, Eval(elevated: true, missOne: true)));
        Assert.Equal(Verdicts.Verified, Verdicts.Decide(ok, passing, healthy, null, Eval(elevated: false, finalState: "Unavailable", started: false)));
        Assert.Equal(Verdicts.Verified, Verdicts.Decide(ok, passing, healthy, null, Eval(elevated: true)));
    }

    [Fact]
    public void Capabilities_say_not_verified_when_telemetry_could_not_run()
    {
        var healthy = new RuntimeResult(StepStatus.Passed, "x", 1, 100, false, null, "1", "Unavailable", [], [], [], null, "forced");
        var caps = Cycle.Capabilities(healthy, Eval(elevated: false, finalState: "Unavailable", started: false));
        Assert.Equal("NotVerified", Assert.Single(caps, c => c.Name.StartsWith("Telemetry collection", StringComparison.Ordinal)).Status);
        Assert.Equal("NotVerified", Assert.Single(caps, c => c.Name == "Telemetry loss detection").Status);
        Assert.Equal("NotVerified", Assert.Single(caps, c => c.Name == "Graceful shutdown").Status);

        var verified = Cycle.Capabilities(healthy, Eval(elevated: true));
        Assert.Equal("Verified", Assert.Single(verified, c => c.Name.StartsWith("Telemetry collection", StringComparison.Ordinal)).Status);
        Assert.Equal("Verified", Assert.Single(verified, c => c.Name == "Graceful shutdown").Status);
    }

    [Fact]
    public void Telemetry_metrics_are_recorded_only_for_elevated_runs()
    {
        var ok = BuildOutput.Evaluate(["x"], [new ProcessOutcome(0, string.Empty, 1, false, null)]);
        var none = RuntimeResult.NotRun("x");
        Assert.Contains(Cycle.Metrics(ok, TestResult.NotRun(), none, Eval(elevated: true)), m => m.Name == "telemetry.stop_ms");
        Assert.DoesNotContain(Cycle.Metrics(ok, TestResult.NotRun(), none, Eval(elevated: false, finalState: "Unavailable", started: false)), m => m.Name.StartsWith("telemetry.", StringComparison.Ordinal));
    }
}