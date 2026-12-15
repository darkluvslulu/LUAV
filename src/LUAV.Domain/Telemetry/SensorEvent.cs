namespace LUAV.Domain.Telemetry;

/// <summary>
/// A provider-independent telemetry event. Every sensor provider must normalise its native
/// events into this shape so the detection engine never depends on a specific provider.
/// </summary>
/// <param name="Kind">Event category.</param>
/// <param name="Timestamp">When the event occurred, as reported by the source.</param>
/// <param name="SourceId">Identifier of the provider that produced the event.</param>
/// <param name="ProcessId">Process the event is attributed to, if known.</param>
/// <param name="Action">Normalised action, for example <c>start</c>, <c>create</c> or <c>connect</c>.</param>
/// <param name="Target">The object acted on (path, key, address), if any.</param>
/// <param name="ParentProcessId">Parent process, when the source reports one (process events).</param>
public sealed record SensorEvent(
    SensorEventKind Kind,
    DateTimeOffset Timestamp,
    string SourceId,
    int? ProcessId,
    string Action,
    string? Target,
    int? ParentProcessId = null);
