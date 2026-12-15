using LUAV.Domain.Telemetry;

namespace LUAV.Sensor.Contracts;

/// <summary>Identity fields assigned by the source to each normalised event.</summary>
/// <param name="SourceId">Provider id.</param>
/// <param name="Sequence">Per-source sequence number.</param>
/// <param name="ReceivedAt">Receive time (UTC).</param>
public readonly record struct EventEnvelope(string SourceId, long Sequence, DateTimeOffset ReceivedAt);

/// <summary>
/// Converts one provider-native record into a normalised event. Must be pure (no I/O) so it can be
/// tested without the provider. Returns <see langword="null"/> for records it does not understand;
/// it must not guess.
/// </summary>
/// <typeparam name="TRaw">Provider-native record type.</typeparam>
public interface IEventNormalizer<in TRaw>
{
    /// <summary>Normalises <paramref name="raw"/>, or returns null if it is not handled.</summary>
    SensorEvent? Normalize(TRaw raw, EventEnvelope envelope);
}
