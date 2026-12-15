using LUAV.Core.Sensors;
using LUAV.Sensor.Contracts;

namespace LUAV.Tests.Unit;

public sealed class SensorHealthMonitorTests
{
    private sealed class ManualClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static (SensorHealthMonitor Monitor, ManualClock Clock) Create()
    {
        var clock = new ManualClock();
        return (new SensorHealthMonitor("test", TimeSpan.FromSeconds(30), clock), clock);
    }

    [Fact]
    public void New_monitor_is_unknown_not_healthy()
    {
        var (m, _) = Create();
        Assert.Equal(SensorHealthState.Unknown, m.GetHealth().State);
    }

    [Fact]
    public void Events_before_start_are_ignored()
    {
        var (m, _) = Create();
        m.RecordEvent();
        Assert.Equal(SensorHealthState.Unknown, m.GetHealth().State);
        Assert.Equal(0, m.GetHealth().EventCount);
    }

    [Fact]
    public void Started_without_events_is_starting_then_stale()
    {
        var (m, clock) = Create();
        m.MarkStarted();
        Assert.Equal(SensorHealthState.Starting, m.GetHealth().State);

        clock.Now += TimeSpan.FromSeconds(31);
        Assert.Equal(SensorHealthState.Stale, m.GetHealth().State);
    }

    [Fact]
    public void Event_makes_healthy_and_silence_makes_stale()
    {
        var (m, clock) = Create();
        m.MarkStarted();
        m.RecordEvent();
        Assert.Equal(SensorHealthState.Healthy, m.GetHealth().State);

        clock.Now += TimeSpan.FromSeconds(30);
        Assert.Equal(SensorHealthState.Healthy, m.GetHealth().State);

        clock.Now += TimeSpan.FromSeconds(1);
        var report = m.GetHealth();
        Assert.Equal(SensorHealthState.Stale, report.State);
        Assert.NotNull(report.Reason);
    }

    [Fact]
    public void Recovery_after_stale_returns_to_healthy()
    {
        var (m, clock) = Create();
        m.MarkStarted();
        m.RecordEvent();
        clock.Now += TimeSpan.FromMinutes(5);
        m.RecordEvent();
        Assert.Equal(SensorHealthState.Healthy, m.GetHealth().State);
        Assert.Equal(2, m.GetHealth().EventCount);
    }

    [Fact]
    public void Unavailable_is_sticky_and_never_becomes_healthy()
    {
        var (m, _) = Create();
        m.MarkStarted();
        m.MarkUnavailable("Requires PPL");
        m.RecordEvent();
        var report = m.GetHealth();
        Assert.Equal(SensorHealthState.Unavailable, report.State);
        Assert.Equal("Requires PPL", report.Reason);
    }

    [Fact]
    public void Faulted_is_reported()
    {
        var (m, _) = Create();
        m.MarkStarted();
        m.MarkFaulted("Session lost");
        Assert.Equal(SensorHealthState.Faulted, m.GetHealth().State);
    }

    [Fact]
    public void Invalid_arguments_throw()
    {
        Assert.Throws<ArgumentException>(() => new SensorHealthMonitor(" ", TimeSpan.FromSeconds(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SensorHealthMonitor("x", TimeSpan.Zero));
    }

    [Fact]
    public void Restart_does_not_clear_unavailable()
    {
        var (m, _) = Create();
        m.MarkUnavailable("Requires admin");
        m.MarkStarted();
        Assert.Equal(SensorHealthState.Unavailable, m.GetHealth().State);
    }

    [Fact]
    public void Provider_loss_is_null_until_reported()
    {
        var (m, _) = Create();
        Assert.Null(m.GetHealth().LostEvents);
        m.SetProviderLost(7);
        Assert.Equal(7, m.GetHealth().LostEvents);
    }

    [Fact]
    public void Dropped_events_are_reported()
    {
        var (m, _) = Create();
        m.MarkStarted();
        m.RecordDropped(3);
        Assert.Equal(3, m.GetHealth().DroppedEvents);
    }
}