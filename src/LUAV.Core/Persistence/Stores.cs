using LUAV.Domain.Health;
using LUAV.Domain.Results;
using LUAV.Domain.Scanning;

namespace LUAV.Core.Persistence;

/// <summary>Durable alerts and their evidence metadata.</summary>
public interface IAlertStore
{
    /// <summary>Stores an alert. Fails (does not throw) on duplicate id.</summary>
    Task<Result> AddAsync(AlertRecord alert, CancellationToken ct);

    /// <summary>Most recent alerts, newest first.</summary>
    Task<IReadOnlyList<AlertRecord>> GetRecentAsync(int limit, CancellationToken ct);
}

/// <summary>Append-only, tamper-evident audit log.</summary>
public interface IAuditLog
{
    /// <summary>Appends an entry, chaining its hash to the previous one.</summary>
    Task<StoredAuditEntry> AppendAsync(AuditEntry entry, CancellationToken ct);

    /// <summary>Most recent entries, newest first.</summary>
    Task<IReadOnlyList<StoredAuditEntry>> GetRecentAsync(int limit, CancellationToken ct);

    /// <summary>Recomputes the chain. Failure names the first entry that does not verify.</summary>
    Task<Result> VerifyAsync(CancellationToken ct);
}

/// <summary>History of scans (summaries; detections go to <see cref="IAlertStore"/>).</summary>
public interface IScanHistoryStore
{
    /// <summary>Records a finished scan.</summary>
    Task AddAsync(ScanRequest request, ScanResult result, CancellationToken ct);

    /// <summary>Most recent scan summaries, newest first.</summary>
    Task<IReadOnlyList<ScanHistoryEntry>> GetRecentAsync(int limit, CancellationToken ct);
}

/// <summary>Health history, for spotting visibility gaps after the fact.</summary>
public interface IHealthHistoryStore
{
    /// <summary>Records component health snapshots.</summary>
    Task AddAsync(IEnumerable<ComponentHealth> snapshots, CancellationToken ct);

    /// <summary>Recent snapshots for one component, newest first.</summary>
    Task<IReadOnlyList<ComponentHealth>> GetRecentAsync(string component, int limit, CancellationToken ct);

    /// <summary>Deletes snapshots older than <paramref name="cutoff"/>. Returns rows deleted.</summary>
    Task<int> PruneAsync(DateTimeOffset cutoff, CancellationToken ct);
}

/// <summary>Persisted settings that change at runtime (installation settings come from configuration files).</summary>
public interface ISettingsStore
{
    /// <summary>Gets a value, or null.</summary>
    Task<string?> GetAsync(string key, CancellationToken ct);

    /// <summary>Sets a value. Keys are validated.</summary>
    Task<Result> SetAsync(string key, string value, CancellationToken ct);
}
/// <summary>Persisted static inspection results.</summary>
public interface IInspectionStore
{
    /// <summary>Stores a result and its archive members in one transaction.</summary>
    Task<Result> AddAsync(LUAV.Domain.Inspection.InspectionResult result, CancellationToken ct);

    /// <summary>Most recent top-level inspections.</summary>
    Task<IReadOnlyList<InspectionSummary>> GetRecentAsync(int limit, CancellationToken ct);

    /// <summary>One inspection by id (top-level or member).</summary>
    Task<InspectionSummary?> GetAsync(Guid scanId, CancellationToken ct);
}
/// <summary>What an incident timeline is built around.</summary>
public enum TimelineScope
{
    /// <summary>The events, inspections and changes linked to one alert.</summary>
    Alert,

    /// <summary>All alerts that share an incident key.</summary>
    Incident,

    /// <summary>One process instance (by instance key).</summary>
    Process,

    /// <summary>Every process whose image had this SHA-256, and inspections of it.</summary>
    Sha256,

    /// <summary>Everything stored in a time range.</summary>
    TimeRange,
}

/// <summary>A timeline query. <see cref="Key"/> is the alert id, incident key, instance key or SHA-256.</summary>
public sealed record TimelineQuery(TimelineScope Scope, string? Key, DateTimeOffset? From = null, DateTimeOffset? To = null, int Limit = 1000);

/// <summary>Persistence for intelligence alerts, the events and processes they refer to, and telemetry gaps.</summary>
public interface IIntelligenceStore
{
    /// <summary>
    /// Writes an alert revision with the records its evidence refers to, in one transaction. A revision that is not
    /// exactly one more than the stored revision is refused (another writer got there first).
    /// </summary>
    Task<Result> SaveAlertAsync(
        LUAV.Domain.Intelligence.IntelAlert alert,
        IReadOnlyList<LUAV.Domain.Intelligence.StoredEvent> events,
        IReadOnlyList<LUAV.Domain.Intelligence.ProcessRecord> processes,
        LUAV.Domain.Intelligence.AlertHistoryEntry change,
        CancellationToken ct);

    /// <summary>Records telemetry gaps (loss, restarts, sequence gaps, duplicates) as they are observed.</summary>
    Task<Result> AddGapsAsync(IReadOnlyList<LUAV.Domain.Intelligence.TelemetryGap> gaps, CancellationToken ct);

    /// <summary>Changes an alert's status, appending to its history. Fails on a disallowed transition or a stale revision.</summary>
    Task<Result<LUAV.Domain.Intelligence.IntelAlert>> SetStatusAsync(Guid alertId, int expectedRevision, LUAV.Domain.Intelligence.AlertStatus status, string actor, string reason, CancellationToken ct);

    /// <summary>One alert, or null.</summary>
    Task<LUAV.Domain.Intelligence.IntelAlert?> GetAlertAsync(Guid alertId, CancellationToken ct);

    /// <summary>Most recently observed alerts first.</summary>
    Task<IReadOnlyList<LUAV.Domain.Intelligence.IntelAlert>> GetAlertsAsync(int limit, CancellationToken ct);

    /// <summary>Fingerprints of findings already stored (used to refuse duplicates after a restart).</summary>
    Task<bool> HasFindingAsync(string fingerprint, CancellationToken ct);

    /// <summary>An alert's change history, oldest first.</summary>
    Task<IReadOnlyList<LUAV.Domain.Intelligence.AlertHistoryEntry>> GetHistoryAsync(Guid alertId, CancellationToken ct);

    /// <summary>Whether an evidence reference resolves to a stored record.</summary>
    Task<bool> ResolvesAsync(LUAV.Domain.Intelligence.IntelEvidence evidence, CancellationToken ct);

    /// <summary>Chronological timeline for the query, from stored records only.</summary>
    Task<IReadOnlyList<LUAV.Domain.Intelligence.TimelineEntry>> GetTimelineAsync(TimelineQuery query, CancellationToken ct);

    /// <summary>
    /// Retention: deletes closed (Resolved/Dismissed) alerts last observed before <paramref name="cutoff"/>, then
    /// events, processes and gaps nothing refers to any more. Open alerts and their evidence are never pruned.
    /// </summary>
    Task<int> PruneAsync(DateTimeOffset cutoff, CancellationToken ct);
}