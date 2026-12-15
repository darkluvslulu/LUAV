using LUAV.Domain.Telemetry;

namespace LUAV.Sensor.Contracts;

/// <summary>
/// A telemetry provider that emits normalised <see cref="SensorEvent"/>s.
/// Implementations must report <see cref="SensorHealthState.Unavailable"/> rather than
/// emitting fabricated events when they cannot observe the system.
/// </summary>
public interface IEventSource
{
    /// <summary>Stable provider identifier, for example <c>etw.kernel-process</c>.</summary>
    string SourceId { get; }

    /// <summary>Event categories this provider can produce.</summary>
    IReadOnlySet<SensorEventKind> Kinds { get; }

    /// <summary>Streams events until cancelled or the provider fails.</summary>
    IAsyncEnumerable<SensorEvent> ReadEventsAsync(CancellationToken cancellationToken);
}
