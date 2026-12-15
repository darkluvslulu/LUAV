using LUAV.Domain.Health;

namespace LUAV.Core.Health;

/// <summary>
/// Collects health from all contributors. A contributor that throws is reported as Faulted with the
/// exception type, never omitted, so a broken health check cannot make the system look healthy.
/// </summary>
public sealed class HealthAggregator
{
    private readonly IReadOnlyList<IHealthContributor> _contributors;
    private readonly TimeProvider _time;

    /// <summary>Creates the aggregator.</summary>
    public HealthAggregator(IEnumerable<IHealthContributor> contributors, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(contributors);
        ArgumentNullException.ThrowIfNull(time);
        _contributors = [.. contributors];
        _time = time;
    }

    /// <summary>Builds a report from every contributor.</summary>
    public HealthReport Collect()
    {
        var now = _time.GetUtcNow();
        var components = new List<ComponentHealth>();
        foreach (var c in _contributors)
        {
            try
            {
                components.AddRange(c.CheckHealth(now));
            }
#pragma warning disable CA1031 // Deliberate: any failure must become a visible Faulted entry, not crash health reporting.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                components.Add(new ComponentHealth($"health-check:{c.GetType().Name}", HealthStatus.Faulted, $"Health check threw {ex.GetType().Name}.", now));
            }
        }

        return HealthReport.From(components, now);
    }
}