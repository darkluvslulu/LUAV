using LUAV.Core.Sensors;
using LUAV.Sensor.Contracts;

namespace LUAV.Tests.Unit;

internal sealed class ManualClock : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => Now;
}

public sealed class SensorHealthMonitorTests
{
    private static (SensorHealthMonitor Monitor, ManualClock Clock) Create()
    {
        var clock = new ManualClock();
        return (new SensorHealthMonitor("test", clock, TimeSpan.FromMinutes(5)), clock);
    }

    [Fact]
    public void New_monitor_is_unknown_not_healthy()
    {
        var (m, _) = Create();
        Assert.Equal(SensorHealthState.Unknown, m.GetHealth().State);
    }

    [Fact]
    public void Starting_then_running_is_healthy_even_without_events()
    {
        var (m, clock) = Create();
        m.MarkStarting();
        Assert.Equal(SensorHealthState.Starting, m.GetHealth().State);
        m.MarkRunning();
        clock.Now += TimeSpan.FromHours(6); // a quiet machine
        var h = m.GetHealth();
        Assert.Equal(SensorHealthState.Healthy, h.State);
        Assert.Contains("quiet machine is not a failure", h.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Drops_degrade_for_the_loss_window_then_recover()
    {
        var (m, clock) = Create();
        m.MarkRunning();
        m.RecordDropped(3);
        var h = m.GetHealth();
        Assert.Equal(SensorHealthState.Degraded, h.State);
        Assert.Equal(3, h.Metrics.Dropped);
        Assert.Contains("dropped 3", h.Reason, StringComparison.Ordinal);

        clock.Now += TimeSpan.FromMinutes(6);
        Assert.Equal(SensorHealthState.Healthy, m.GetHealth().State);
        Assert.Equal(3, m.GetHealth().Metrics.Dropped); // counters are cumulative
    }

    [Fact]
    public void Provider_loss_is_null_until_reported_and_increase_degrades()
    {
        var (m, clock) = Create();
        m.MarkRunning();
        Assert.Null(m.GetHealth().Metrics.Lost);
        m.SetProviderLost(0);
        Assert.Equal(0, m.GetHealth().Metrics.Lost);
        Assert.Equal(SensorHealthState.Healthy, m.GetHealth().State);
        m.SetProviderLost(7);
        Assert.Equal(SensorHealthState.Degraded, m.GetHealth().State);
        clock.Now += TimeSpan.FromMinutes(6);
        m.SetProviderLost(7); // unchanged total: no new loss
        Assert.Equal(SensorHealthState.Healthy, m.GetHealth().State);
    }

    [Fact]
    public void Recovery_is_degraded_and_counted()
    {
        var (m, clock) = Create();
        m.MarkRunning();
        m.MarkRecovering("session ended");
        var h = m.GetHealth();
        Assert.Equal(SensorHealthState.Degraded, h.State);
        Assert.Equal(1, h.Metrics.RecoveryAttempts);
        m.MarkRunning();
        Assert.Equal(SensorHealthState.Degraded, m.GetHealth().State); // still inside the window
        clock.Now += TimeSpan.FromMinutes(6);
        Assert.Equal(SensorHealthState.Healthy, m.GetHealth().State);
        Assert.Equal(1, m.GetHealth().Metrics.RecoveryAttempts);
    }

    [Fact]
    public void Failed_visibility_self_test_degrades_until_verified()
    {
        var (m, _) = Create();
        m.MarkRunning();
        m.MarkVisibilityUnverified("canary not observed");
        Assert.Equal(SensorHealthState.Degraded, m.GetHealth().State);
        m.MarkVisibilityVerified();
        Assert.Equal(SensorHealthState.Healthy, m.GetHealth().State);
    }

    [Fact]
    public void Terminal_states_are_not_undone()
    {
        var (m, _) = Create();
        m.MarkUnavailable("needs admin");
        m.MarkStarting();
        m.MarkRunning();
        m.MarkStopped();
        Assert.Equal(SensorHealthState.Unavailable, m.GetHealth().State);

        var (f, _) = Create();
        f.MarkRunning();
        f.MarkFailed("gave up");
        f.MarkRunning();
        f.MarkRecovering("late");
        Assert.Equal(SensorHealthState.Failed, f.GetHealth().State);
        Assert.Equal("gave up", f.GetHealth().Reason);
    }

    [Fact]
    public void Stopped_is_reported()
    {
        var (m, _) = Create();
        m.MarkRunning();
        m.MarkStopped();
        Assert.Equal(SensorHealthState.Stopped, m.GetHealth().State);
    }

    [Fact]
    public void Delivery_metrics_track_latency_rate_and_rejections()
    {
        var (m, clock) = Create();
        m.MarkRunning();
        m.RecordReceived();
        m.RecordReceived();
        m.RecordDelivered(clock.Now.AddMilliseconds(-20), 15);
        m.RecordRejected("event.process.invalid");
        var metrics = m.GetHealth().Metrics;
        Assert.Equal(2, metrics.Received);
        Assert.Equal(1, metrics.Delivered);
        Assert.Equal(1, metrics.Rejected);
        Assert.Equal("event.process.invalid", metrics.LastRejectReason);
        Assert.Equal(20, metrics.MeanIngestLatencyMs, 3);
        Assert.Equal(15, metrics.MeanNormalizeMicros, 3);
        Assert.Equal(Math.Round(1 / 60.0, 2), metrics.EventsPerSecond);
        Assert.Equal(clock.Now, m.GetHealth().LastEventAt);
    }

    [Fact]
    public void Invalid_arguments_throw()
    {
        Assert.Throws<ArgumentException>(() => new SensorHealthMonitor(" "));
        var (m, _) = Create();
        Assert.Throws<ArgumentOutOfRangeException>(() => m.RecordDropped(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => m.SetProviderLost(-1));
    }
}