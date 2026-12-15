namespace LUAV.Sensor.Contracts;

/// <summary>
/// Visibility state of a sensor. Only <see cref="Healthy"/> means events are known to be arriving.
/// </summary>
public enum SensorHealthState
{
    /// <summary>State not yet established. Must never be shown as protected.</summary>
    Unknown,

    /// <summary>The provider cannot run here (missing eligibility, privilege or API).</summary>
    Unavailable,

    /// <summary>Running, but no event has arrived yet.</summary>
    Starting,

    /// <summary>Events are arriving within the expected interval.</summary>
    Healthy,

    /// <summary>No events within the expected interval: visibility may be lost.</summary>
    Stale,

    /// <summary>The provider reported a failure.</summary>
    Faulted,
}
