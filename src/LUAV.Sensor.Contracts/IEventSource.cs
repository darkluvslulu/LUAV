using LUAV.Domain.Telemetry;

namespace LUAV.Sensor.Contracts;

/// <summary>
/// A telemetry provider emitting normalised <see cref="SensorEvent"/>s. One stream per provider; the
/// event type and <see cref="Kinds"/> carry the category (see ADR-0007 for why there are no per-kind
/// source interfaces). Providers must never emit fabricated events; when they cannot observe the system
/// they report so through <see cref="EvaluateCapability"/> and <see cref="ISensorHealth"/>.
/// </summary>
public interface IEventSource : ISensorHealth
{
    /// <summary>Stable provider identifier, for example <c>etw.kernel-process</c>.</summary>
    string SourceId { get; }

    /// <summary>Event categories this provider can produce.</summary>
    IReadOnlySet<SensorEventKind> Kinds { get; }

    /// <summary>Checks prerequisites without starting collection.</summary>
    SensorCapability EvaluateCapability();

    /// <summary>
    /// Streams events until cancelled or the provider fails. Completes immediately (no events) when the
    /// provider is unavailable; the reason is then in <see cref="ISensorHealth.GetHealth"/>.
    /// </summary>
    IAsyncEnumerable<SensorEvent> ReadEventsAsync(CancellationToken cancellationToken);
}
