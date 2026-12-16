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