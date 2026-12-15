using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers.Etw;

namespace LUAV.Tests;

public sealed class KernelProcessNormalizerTests
{
    private static readonly DateTimeOffset T = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Start_event_maps_to_process_start_with_lineage()
    {
        var e = KernelProcessNormalizer.Normalize("src", 1, T, 1234, 567, @"\Device\HarddiskVolume3\Windows\System32\cmd.exe");
        Assert.NotNull(e);
        Assert.Equal(SensorEventKind.Process, e.Kind);
        Assert.Equal("start", e.Action);
        Assert.Equal(1234, e.ProcessId);
        Assert.Equal(567, e.ParentProcessId);
        Assert.EndsWith("cmd.exe", e.Target, StringComparison.Ordinal);
    }

    [Fact]
    public void Stop_event_maps_to_process_stop()
    {
        var e = KernelProcessNormalizer.Normalize("src", 2, T, 1234, null, null);
        Assert.Equal("stop", e?.Action);
        Assert.Null(e?.Target);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(99)]
    public void Unknown_event_ids_are_not_guessed(int id) =>
        Assert.Null(KernelProcessNormalizer.Normalize("src", id, T, 1, null, null));

    [Fact]
    public async Task Without_elevation_source_is_unavailable_and_yields_nothing()
    {
        var source = new EtwProcessEventSource(isElevated: () => false);
        var count = 0;
        await foreach (var _ in source.ReadEventsAsync(CancellationToken.None))
        {
            count++;
        }

        Assert.Equal(0, count);
        var health = source.GetHealth();
        Assert.Equal(SensorHealthState.Unavailable, health.State);
        Assert.Contains("administrator", health.Reason, StringComparison.Ordinal);
    }
}
