namespace LUAV.Sensor.Contracts;

/// <summary>
/// A Windows security capability reserved for eligible vendors (e.g. ETW Threat-Intelligence, AM-PPL, ELAM,
/// Windows Security Center registration). LUAV describes these honestly and never simulates them; standard
/// telemetry never depends on them (ADR-0004).
/// </summary>
/// <param name="Id">Stable identifier, e.g. <c>etw-ti</c>.</param>
/// <param name="Name">Display name.</param>
/// <param name="Availability">Always <see cref="CapabilityAvailability.Unavailable"/> until a real integration exists.</param>
/// <param name="EligibilityRequirements">What Microsoft requires before the capability can be used (per its public documentation).</param>
/// <param name="CurrentStatus">What LUAV observed or knows about this machine/build right now.</param>
/// <param name="MissingPrerequisites">Prerequisites LUAV does not meet.</param>
/// <param name="Limitations">What LUAV cannot see or do without it.</param>
public sealed record RestrictedCapability(
    string Id,
    string Name,
    CapabilityAvailability Availability,
    IReadOnlyList<string> EligibilityRequirements,
    string CurrentStatus,
    IReadOnlyList<string> MissingPrerequisites,
    IReadOnlyList<string> Limitations);