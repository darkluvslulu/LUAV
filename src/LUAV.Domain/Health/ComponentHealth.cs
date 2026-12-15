namespace LUAV.Domain.Health;

/// <summary>Health of a LUAV component. Only <see cref="Healthy"/> may be presented as working.</summary>
public enum HealthStatus
{
    /// <summary>Not yet determined.</summary>
    Unknown,

    /// <summary>Working as intended.</summary>
    Healthy,

    /// <summary>Working with reduced capability.</summary>
    Degraded,

    /// <summary>Cannot work here (not implemented, not permitted, not eligible).</summary>
    Unavailable,

    /// <summary>Failed.</summary>
    Faulted,
}

/// <summary>Point-in-time health of one component.</summary>
/// <param name="Component">Stable component id, e.g. <c>storage</c> or <c>sensor:etw.kernel-process</c>.</param>
/// <param name="Status">Status.</param>
/// <param name="Detail">Reason for anything other than Healthy.</param>
/// <param name="ObservedAt">When observed (UTC).</param>
public sealed record ComponentHealth(string Component, HealthStatus Status, string? Detail, DateTimeOffset ObservedAt);

/// <summary>Aggregate health. The overall status is the worst component status.</summary>
/// <param name="Overall">Worst status among components (Unknown when there are none).</param>
/// <param name="Components">Component reports.</param>
/// <param name="GeneratedAt">When generated (UTC).</param>
public sealed record HealthReport(HealthStatus Overall, IReadOnlyList<ComponentHealth> Components, DateTimeOffset GeneratedAt)
{
    /// <summary>Builds a report; overall is the worst component status.</summary>
    public static HealthReport From(IReadOnlyList<ComponentHealth> components, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(components);
        var overall = components.Count == 0 ? HealthStatus.Unknown : components.Max(c => Rank(c.Status)) switch
        {
            0 => HealthStatus.Healthy,
            1 => HealthStatus.Degraded,
            2 => HealthStatus.Unknown,
            3 => HealthStatus.Unavailable,
            _ => HealthStatus.Faulted,
        };

        return new HealthReport(overall, components, now);
    }

    private static int Rank(HealthStatus s) => s switch
    {
        HealthStatus.Healthy => 0,
        HealthStatus.Degraded => 1,
        HealthStatus.Unknown => 2,
        HealthStatus.Unavailable => 3,
        _ => 4,
    };
}