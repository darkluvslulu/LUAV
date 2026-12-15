namespace LUAV.Sensor.Contracts;

/// <summary>Whether a provider can operate on this machine.</summary>
public enum CapabilityAvailability
{
    /// <summary>Not yet evaluated.</summary>
    NotEvaluated,

    /// <summary>All prerequisites met.</summary>
    Available,

    /// <summary>Operates with reduced visibility (reason explains what is missing).</summary>
    Degraded,

    /// <summary>Cannot operate here (missing privilege, eligibility, OS feature or API).</summary>
    Unavailable,
}

/// <summary>Result of evaluating a provider's prerequisites, before any events are read.</summary>
/// <param name="Availability">Availability.</param>
/// <param name="Requirement">What the provider needs, e.g. "Administrator" or "AM-PPL (MVI membership)".</param>
/// <param name="Reason">Why it is not <see cref="CapabilityAvailability.Available"/>, if applicable.</param>
public sealed record SensorCapability(CapabilityAvailability Availability, string Requirement, string? Reason = null);
