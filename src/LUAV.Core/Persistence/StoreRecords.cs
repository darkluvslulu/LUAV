using LUAV.Domain.Detection;

namespace LUAV.Core.Persistence;

/// <summary>A durable alert: one detection plus where and when it was raised.</summary>
/// <param name="Id">Alert id.</param>
/// <param name="CreatedAt">Creation time (UTC).</param>
/// <param name="Detection">The detection, including its evidence references.</param>
/// <param name="SubjectPath">Affected file path, if any. Stored because remediation needs it.</param>
public sealed record AlertRecord(Guid Id, DateTimeOffset CreatedAt, DetectionResult Detection, string? SubjectPath);

/// <summary>Outcome of an audited action.</summary>
public enum AuditOutcome
{
    /// <summary>Performed.</summary>
    Succeeded,

    /// <summary>Attempted and failed.</summary>
    Failed,

    /// <summary>Refused (authorisation/validation).</summary>
    Denied,
}

/// <summary>An audit entry to append. Do not put secrets or file contents in any field.</summary>
/// <param name="At">Time (UTC).</param>
/// <param name="Actor">Who: <c>service</c>, or a user SID once IPC exists.</param>
/// <param name="Action">Stable action id, e.g. <c>service.start</c>.</param>
/// <param name="Target">What it acted on, if anything.</param>
/// <param name="Outcome">Outcome.</param>
/// <param name="Detail">Short detail.</param>
public sealed record AuditEntry(DateTimeOffset At, string Actor, string Action, string? Target, AuditOutcome Outcome, string? Detail);

/// <summary>A stored audit entry with its position and chain hash.</summary>
/// <param name="Sequence">Position in the log, from 1.</param>
/// <param name="Entry">The entry.</param>
/// <param name="Hash">SHA-256 over previous hash and this entry (hex).</param>
public sealed record StoredAuditEntry(long Sequence, AuditEntry Entry, string Hash);

/// <summary>Stored summary of a scan. Individual detections are stored as alerts.</summary>
/// <param name="RequestId">Request id.</param>
/// <param name="Path">Scanned path.</param>
/// <param name="Outcome">Outcome.</param>
/// <param name="StartedAt">Start (UTC).</param>
/// <param name="CompletedAt">End (UTC).</param>
/// <param name="FilesScanned">Scanned.</param>
/// <param name="FilesSkipped">Skipped.</param>
/// <param name="FilesFailed">Failed.</param>
/// <param name="DetectionCount">Detections.</param>
/// <param name="ErrorCount">Errors.</param>
public sealed record ScanHistoryEntry(
    Guid RequestId,
    string Path,
    LUAV.Domain.Scanning.ScanOutcome Outcome,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    int FilesScanned,
    int FilesSkipped,
    int FilesFailed,
    int DetectionCount,
    int ErrorCount);
/// <summary>A stored inspection as read back (detections and evidence included; stage and finding details as stored JSON).</summary>
public sealed record InspectionSummary(
    Guid ScanId,
    Guid? ParentScanId,
    string Path,
    string? Sha256,
    long? Size,
    string Format,
    LUAV.Domain.Inspection.InspectionVerdict Verdict,
    double? Confidence,
    string Reason,
    string EngineVersion,
    string RuleSetVersion,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    string StagesJson,
    string FindingsJson,
    IReadOnlyList<StoredDetection> Detections);

/// <summary>A stored detection.</summary>
public sealed record StoredDetection(string RuleId, int RuleVersion, string Category, Severity Severity, double Confidence, string Explanation, string EvidenceJson);