using LUAV.Core.Health;
using LUAV.Domain.Health;
using LUAV.Sensor.Contracts;

namespace LUAV.Core.Sensors;

/// <summary>Combined view of one sensor: what it is and how it is doing.</summary>
/// <param name="SourceId">Provider id.</param>
/// <param name="DisplayName">Human name.</param>
/// <param name="Implementation">Implementation status.</param>
/// <param name="Health">Live health for implemented sensors; null for unimplemented ones.</param>
/// <param name="Status">Mapped health status (Unavailable for anything not implemented).</param>
/// <param name="Detail">Reason/requirement.</param>
public sealed record SensorStatus(
    string SourceId,
    string DisplayName,
    SensorImplementation Implementation,
    SensorHealthReport? Health,
    HealthStatus Status,
    string? Detail);

/// <summary>
/// The set of sensors LUAV knows about: registered providers (real) plus descriptors of planned or gated
/// sensors (never backed by fake sources). Duplicate source ids are rejected.
/// </summary>
public sealed class SensorRegistry : IHealthContributor
{
    private readonly Dictionary<string, IEventSource> _sources = new(StringComparer.Ordinal);
    private readonly Dictionary<string, SensorDescriptor> _descriptors = new(StringComparer.Ordinal);

    /// <summary>Creates the registry.</summary>
    /// <param name="sources">Implemented providers.</param>
    /// <param name="unavailable">Descriptors for sensors with no provider. Must not be <see cref="SensorImplementation.Implemented"/>.</param>
    public SensorRegistry(IEnumerable<IEventSource> sources, IEnumerable<SensorDescriptor> unavailable)
    {
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(unavailable);

        foreach (var s in sources)
        {
            if (!_sources.TryAdd(s.SourceId, s))
            {
                throw new ArgumentException($"Duplicate sensor '{s.SourceId}'.", nameof(sources));
            }
        }

        foreach (var d in unavailable)
        {
            if (d.Implementation == SensorImplementation.Implemented)
            {
                throw new ArgumentException($"Descriptor '{d.SourceId}' claims Implemented but has no provider.", nameof(unavailable));
            }

            if (_sources.ContainsKey(d.SourceId) || !_descriptors.TryAdd(d.SourceId, d))
            {
                throw new ArgumentException($"Duplicate sensor '{d.SourceId}'.", nameof(unavailable));
            }
        }
    }

    /// <summary>Implemented providers.</summary>
    public IReadOnlyCollection<IEventSource> Sources => _sources.Values;

    /// <summary>Status of every known sensor, implemented ones first.</summary>
    public IReadOnlyList<SensorStatus> GetStatuses()
    {
        var list = new List<SensorStatus>();
        foreach (var s in _sources.Values)
        {
            var h = s.GetHealth();
            list.Add(new SensorStatus(s.SourceId, s.SourceId, SensorImplementation.Implemented, h, Map(h.State), h.Reason));
        }

        foreach (var d in _descriptors.Values)
        {
            var detail = d.Implementation switch
            {
                SensorImplementation.EligibilityGated => $"Requires restricted capability: {d.Requirement}",
                SensorImplementation.DisabledByConfiguration => $"Disabled by configuration ({d.Requirement})",
                _ => $"Not implemented yet ({d.Requirement})",
            };
            list.Add(new SensorStatus(d.SourceId, d.DisplayName, d.Implementation, null, HealthStatus.Unavailable, detail));
        }

        return list;
    }

    /// <inheritdoc />
    public IEnumerable<ComponentHealth> CheckHealth(DateTimeOffset now) =>
        GetStatuses().Select(s => new ComponentHealth($"sensor:{s.SourceId}", s.Status, s.Detail, now));

    /// <summary>Maps sensor state to component health. Loss evidence is already reflected as Degraded by the sensor.</summary>
    public static HealthStatus Map(SensorHealthState state) => state switch
    {
        SensorHealthState.Healthy => HealthStatus.Healthy,
        SensorHealthState.Degraded => HealthStatus.Degraded,
        SensorHealthState.Starting => HealthStatus.Unknown,
        SensorHealthState.Unavailable => HealthStatus.Unavailable,
        SensorHealthState.Failed => HealthStatus.Faulted,
        SensorHealthState.Stopped => HealthStatus.Unavailable,
        _ => HealthStatus.Unknown,
    };
}