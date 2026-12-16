using LUAV.Domain.Telemetry;

namespace LUAV.Core.Sensors;

/// <summary>Implementation status of a sensor known to LUAV.</summary>
public enum SensorImplementation
{
    /// <summary>A real provider exists and is registered.</summary>
    Implemented,

    /// <summary>Planned; no code exists. Always reported Unavailable.</summary>
    NotImplemented,

    /// <summary>Requires a restricted capability LUAV does not have (ADR-0004). Always reported Unavailable.</summary>
    EligibilityGated,

    /// <summary>Implemented, but switched off in configuration on this host.</summary>
    DisabledByConfiguration,
}

/// <summary>Describes a sensor that is planned or gated but has no provider, so it can be shown honestly as unavailable.</summary>
/// <param name="SourceId">Provider id it will use.</param>
/// <param name="DisplayName">Human name.</param>
/// <param name="Kinds">Event kinds it would produce.</param>
/// <param name="Implementation">Status.</param>
/// <param name="Requirement">What it needs (privilege, eligibility, milestone).</param>
public sealed record SensorDescriptor(
    string SourceId,
    string DisplayName,
    IReadOnlySet<SensorEventKind> Kinds,
    SensorImplementation Implementation,
    string Requirement);