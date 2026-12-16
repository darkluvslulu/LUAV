namespace LUAV.Sensor.Contracts;

/// <summary>Counters and gauges describing a sensor's throughput and loss.</summary>
/// <param name="Received">Raw events received from the provider.</param>
/// <param name="Delivered">Normalised events delivered to the consumer.</param>
/// <param name="Dropped">Events LUAV discarded because its bounded queue was full.</param>
/// <param name="Lost">Events the provider itself reports lost (e.g. ETW buffer loss); null when not reportable.</param>
/// <param name="Rejected">Raw events rejected as malformed or unrecognised during normalisation/validation.</param>
/// <param name="QueueDepth">Current depth of the raw event queue.</param>
/// <param name="QueueCapacity">Capacity of the raw event queue.</param>
/// <param name="EventsPerSecond">Delivered events per second over the last 60 s.</param>
/// <param name="MeanIngestLatencyMs">Mean time from event timestamp to delivery, over delivered events.</param>
/// <param name="MaxIngestLatencyMs">Maximum time from event timestamp to delivery.</param>
/// <param name="MeanNormalizeMicros">Mean normalisation + validation + enrichment time per event (µs).</param>
/// <param name="RecoveryAttempts">Times the provider was restarted after an unexpected failure.</param>
/// <param name="LastRejectReason">Why the most recent raw event was rejected, if any.</param>
/// <param name="Filtered">Raw events discarded by design before queueing (coalesced duplicates, unresolvable file names). Not loss.</param>
public sealed record SensorMetrics(
    long Received,
    long Delivered,
    long Dropped,
    long? Lost,
    long Rejected,
    int QueueDepth,
    int QueueCapacity,
    double EventsPerSecond,
    double MeanIngestLatencyMs,
    double MaxIngestLatencyMs,
    double MeanNormalizeMicros,
    int RecoveryAttempts,
    string? LastRejectReason = null,
    long Filtered = 0)
{
    /// <summary>Empty metrics.</summary>
    public static SensorMetrics Empty { get; } = new(0, 0, 0, null, 0, 0, 0, 0, 0, 0, 0, 0);
}

/// <summary>A point-in-time health snapshot of one sensor.</summary>
/// <param name="SourceId">Provider identifier.</param>
/// <param name="State">Current state.</param>
/// <param name="LastEventAt">When the most recent event was delivered, if any. Informational: silence is not failure.</param>
/// <param name="Metrics">Counters.</param>
/// <param name="Reason">Explanation for anything other than Healthy, and any health-check limitation.</param>
public sealed record SensorHealthReport(
    string SourceId,
    SensorHealthState State,
    DateTimeOffset? LastEventAt,
    SensorMetrics Metrics,
    string? Reason)
{
    /// <summary>Delivered events (shortcut).</summary>
    public long EventCount => Metrics.Delivered;
}