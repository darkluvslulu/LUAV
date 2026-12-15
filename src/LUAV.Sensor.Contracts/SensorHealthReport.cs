namespace LUAV.Sensor.Contracts;

/// <summary>A point-in-time health snapshot of one sensor.</summary>
/// <param name="SourceId">Provider identifier.</param>
/// <param name="State">Current state.</param>
/// <param name="LastEventAt">Time the most recent event was received, if any.</param>
/// <param name="EventCount">Events received since the provider started.</param>
/// <param name="DroppedEvents">Events lost before reaching the engine. Non-zero means visibility gaps.</param>
/// <param name="Reason">Human-readable explanation for any non-healthy state.</param>
public sealed record SensorHealthReport(
    string SourceId,
    SensorHealthState State,
    DateTimeOffset? LastEventAt,
    long EventCount,
    long DroppedEvents,
    string? Reason);
