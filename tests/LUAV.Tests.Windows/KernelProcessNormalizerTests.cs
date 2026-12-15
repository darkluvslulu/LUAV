using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers.Etw;

namespace LUAV.Tests.Windows;

public sealed class KernelProcessNormalizerTests
{
    private static readonly DateTimeOffset T = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly EventEnvelope Env = new("src", 42, T.AddMilliseconds(5));
    private readonly KernelProcessNormalizer _n = new();

    [Fact]
    public void Start_event_maps_identity_lineage_and_envelope()
    {
        var created = T.AddMilliseconds(-1);
        var e = Assert.IsType<ProcessEvent>(_n.Normalize(new(1, T, 1234, created, 567, @"C:\Windows\System32\cmd.exe"), Env));

        Assert.Equal(EventAction.ProcessStart, e.Action);
        Assert.Equal(SensorEventKind.Process, e.Kind);
        Assert.Equal(new ProcessIdentity(1234, created), e.Process);
        Assert.Equal(567, e.Parent?.ProcessId);
        Assert.Null(e.Parent?.StartTime);
        Assert.Equal(@"C:\Windows\System32\cmd.exe", e.ImagePath);
        Assert.Equal("src", e.SourceId);
        Assert.Equal(42, e.Sequence);
        Assert.Equal(T, e.Timestamp);
        Assert.Equal(Env.ReceivedAt, e.ReceivedAt);
        Assert.NotEqual(Guid.Empty, e.EventId);
    }

    [Fact]
    public void Start_without_create_time_uses_event_time()
    {
        var e = _n.Normalize(new(1, T, 1, null, null, null), Env);
        Assert.Equal(T, e?.Process?.StartTime);
    }

    [Fact]
    public void Stop_without_create_time_has_unknown_start()
    {
        var e = Assert.IsType<ProcessEvent>(_n.Normalize(new(2, T, 1234, null, null, "  "), Env));
        Assert.Equal(EventAction.ProcessStop, e.Action);
        Assert.Null(e.Process?.StartTime);
        Assert.Null(e.ImagePath);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(99)]
    public void Unknown_event_ids_are_not_guessed(int id) =>
        Assert.Null(_n.Normalize(new(id, T, 1, null, null, null), Env));

    [Fact]
    public void Negative_pid_is_rejected() =>
        Assert.Null(_n.Normalize(new(1, T, -1, null, null, null), Env));

    [Fact]
    public async Task Without_elevation_source_is_unavailable_and_yields_nothing()
    {
        var source = new EtwProcessEventSource(isElevated: () => false);
        Assert.Equal(CapabilityAvailability.Unavailable, source.EvaluateCapability().Availability);

        var count = 0;
        await foreach (var _ in source.ReadEventsAsync(CancellationToken.None))
        {
            count++;
        }

        Assert.Equal(0, count);
        var health = source.GetHealth();
        Assert.Equal(SensorHealthState.Unavailable, health.State);
        Assert.Contains("administrator", health.Reason, StringComparison.Ordinal);
        Assert.Null(health.LostEvents);
    }
}