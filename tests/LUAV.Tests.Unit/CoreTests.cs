using LUAV.Core.Health;
using LUAV.Core.Sensors;
using LUAV.Domain.Health;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

namespace LUAV.Tests.Unit;

internal sealed class FixedClock(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}

/// <summary>Test double: reports a fixed health and never emits events.</summary>
internal sealed class SilentSource(string id, SensorHealthState state, long dropped = 0) : IEventSource
{
    public string SourceId => id;

    public IReadOnlySet<SensorEventKind> Kinds { get; } = new HashSet<SensorEventKind> { SensorEventKind.Process };

    public SensorCapability EvaluateCapability() => new(CapabilityAvailability.Available, "test");

    public SensorHealthReport GetHealth() => new(id, state, null, 0, dropped, null, state == SensorHealthState.Healthy ? null : "test");

    public async IAsyncEnumerable<SensorEvent> ReadEventsAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await Task.CompletedTask;
        yield break;
    }
}

public sealed class SensorRegistryTests
{
    private static SensorDescriptor Planned(string id, SensorImplementation impl = SensorImplementation.NotImplemented) =>
        new(id, id, new HashSet<SensorEventKind>(), impl, "planned");

    [Fact]
    public void Unimplemented_sensors_are_unavailable_with_reason()
    {
        var r = new SensorRegistry([], [Planned("file"), Planned("ti", SensorImplementation.EligibilityGated)]);
        var statuses = r.GetStatuses();
        Assert.All(statuses, s => Assert.Equal(HealthStatus.Unavailable, s.Status));
        Assert.Contains(statuses, s => s.Detail!.Contains("Not implemented", StringComparison.Ordinal));
        Assert.Contains(statuses, s => s.Detail!.Contains("restricted capability", StringComparison.Ordinal));
        Assert.Empty(r.Sources);
    }

    [Fact]
    public void Descriptor_claiming_implemented_is_rejected() =>
        Assert.Throws<ArgumentException>(() => new SensorRegistry([], [Planned("x", SensorImplementation.Implemented)]));

    [Fact]
    public void Duplicate_ids_are_rejected()
    {
        Assert.Throws<ArgumentException>(() => new SensorRegistry([new SilentSource("a", SensorHealthState.Healthy), new SilentSource("a", SensorHealthState.Healthy)], []));
        Assert.Throws<ArgumentException>(() => new SensorRegistry([new SilentSource("a", SensorHealthState.Healthy)], [Planned("a")]));
    }

    [Theory]
    [InlineData(SensorHealthState.Healthy, 0, HealthStatus.Healthy)]
    [InlineData(SensorHealthState.Healthy, 3, HealthStatus.Degraded)]
    [InlineData(SensorHealthState.Starting, 0, HealthStatus.Unknown)]
    [InlineData(SensorHealthState.Stale, 0, HealthStatus.Degraded)]
    [InlineData(SensorHealthState.Unavailable, 0, HealthStatus.Unavailable)]
    [InlineData(SensorHealthState.Faulted, 0, HealthStatus.Faulted)]
    [InlineData(SensorHealthState.Unknown, 0, HealthStatus.Unknown)]
    public void State_mapping(SensorHealthState state, long loss, HealthStatus expected) =>
        Assert.Equal(expected, SensorRegistry.Map(state, loss));

    [Fact]
    public void Registry_contributes_one_component_per_sensor()
    {
        var r = new SensorRegistry([new SilentSource("etw", SensorHealthState.Healthy)], [Planned("file")]);
        var comps = r.CheckHealth(DateTimeOffset.UnixEpoch).ToList();
        Assert.Equal(["sensor:etw", "sensor:file"], comps.Select(c => c.Component));
    }
}

public sealed class HealthAggregatorTests
{
    private sealed class Throwing : IHealthContributor
    {
        public IEnumerable<ComponentHealth> CheckHealth(DateTimeOffset now) => throw new InvalidOperationException("boom");
    }

    private sealed class Fixed(HealthStatus s) : IHealthContributor
    {
        public IEnumerable<ComponentHealth> CheckHealth(DateTimeOffset now) => [new ComponentHealth("fixed", s, null, now)];
    }

    [Fact]
    public void Throwing_contributor_becomes_faulted_not_hidden()
    {
        var report = new HealthAggregator([new Fixed(HealthStatus.Healthy), new Throwing()], new FixedClock(DateTimeOffset.UnixEpoch)).Collect();
        Assert.Equal(HealthStatus.Faulted, report.Overall);
        Assert.Contains(report.Components, c => c.Component == "health-check:Throwing" && c.Status == HealthStatus.Faulted);
    }

    [Fact]
    public void No_contributors_is_unknown_not_healthy() =>
        Assert.Equal(HealthStatus.Unknown, new HealthAggregator([], TimeProvider.System).Collect().Overall);
}