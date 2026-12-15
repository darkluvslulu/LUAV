namespace LUAV.Sensor.Contracts;

/// <summary>
/// Lifecycle and visibility state of a sensor. A quiet machine is not a failure: silence alone never
/// moves a sensor out of <see cref="Healthy"/>. Only provider-specific evidence (session gone, errors,
/// drops, loss) does.
/// </summary>
public enum SensorHealthState
{
    /// <summary>Not yet started.</summary>
    Unknown,

    /// <summary>Starting; not yet confirmed running.</summary>
    Starting,

    /// <summary>Running, provider confirmed alive, no recent loss.</summary>
    Healthy,

    /// <summary>Running with reduced visibility: recent drops/loss, or recovering after a provider failure.</summary>
    Degraded,

    /// <summary>Cannot run here (missing privilege, eligibility or OS feature). Not retried.</summary>
    Unavailable,

    /// <summary>Failed and gave up after recovery attempts.</summary>
    Failed,

    /// <summary>Stopped deliberately (cancellation/shutdown).</summary>
    Stopped,
}