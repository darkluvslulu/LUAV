namespace LUAV.Sensor.Contracts;

/// <summary>A point-in-time health snapshot of one sensor.</summary>
/// <param name="SourceId">Provider identifier.</param>
/// <param name="State">Current state.</param>
/// <param name="LastEventAt">Time the most recent event was received, if any.</param>
/// <param name="EventCount">Events delivered since the provider started.</param>
/// <param name="DroppedEvents">Events LUAV discarded (back-pressure). Non-zero means visibility gaps.</param>
/// <param name="LostEvents">Events the underlying provider reports it lost (e.g. ETW buffer loss); null when the provider cannot report this.</param>
/// <param name="Reason">Explanation for any non-healthy state.</param>
public sealed record SensorHealthReport(
    string SourceId,
    SensorHealthState State,
    DateTimeOffset? LastEventAt,
    long EventCount,
    long DroppedEvents,
    long? LostEvents,
    string? Reason);
