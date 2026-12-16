using LUAV.Domain.Detection;
using LUAV.Domain.Results;

namespace LUAV.Domain.Intelligence;

/// <summary>How a piece of evidence was obtained. Kept separate so a reader can tell facts from conclusions.</summary>
public enum EvidenceNature
{
    /// <summary>A telemetry event or inspection result exactly as recorded.</summary>
    Observed,

    /// <summary>A relationship LUAV established between observations (attribution to a process, a time window).</summary>
    Correlated,

    /// <summary>An analytical conclusion drawn by a rule from observed and correlated evidence.</summary>
    Conclusion,

    /// <summary>A possibility that the evidence does not establish (for example, a parent outside the observed tree).</summary>
    Hypothesis,
}

/// <summary>What an intelligence evidence reference points at. Every kind resolves to a persisted record.</summary>
public enum IntelEvidenceKind
{
    /// <summary>A normalized sensor event; the id is its event id (table <c>intel_events</c>).</summary>
    Event,

    /// <summary>An M5 static inspection; the id is its scan id (table <c>inspections</c>).</summary>
    Inspection,

    /// <summary>A process instance; the id is its instance key (table <c>intel_processes</c>).</summary>
    Process,

    /// <summary>A telemetry gap, restart or loss record; the id is its gap id (table <c>intel_telemetry_gaps</c>).</summary>
    TelemetryGap,
}

/// <summary>One reference from a finding to the record that supports it.</summary>
public sealed record IntelEvidence(IntelEvidenceKind Kind, string Id, EvidenceNature Nature, DateTimeOffset? At, string Note)
{
    /// <summary>Validates and bounds an evidence reference.</summary>
    public static Result<IntelEvidence> Create(IntelEvidenceKind kind, string id, EvidenceNature nature, DateTimeOffset? at, string note)
    {
        if (!Enum.IsDefined(kind) || !Enum.IsDefined(nature))
        {
            return Error.Validation("intel.evidence.kind", "Unknown evidence kind or nature.");
        }

        if (string.IsNullOrWhiteSpace(id) || id.Length > 160)
        {
            return Error.Validation("intel.evidence.id", "Evidence id is required and at most 160 characters.");
        }

        note ??= string.Empty;
        return new IntelEvidence(kind, id, nature, at, note.Length <= 500 ? note : note[..499] + "…");
    }
}

/// <summary>How complete the telemetry was for the activity a finding or alert describes.</summary>
public enum TelemetryCompleteness
{
    /// <summary>No loss, gap, restart or late delivery was recorded for the relevant sensors in the relevant window.</summary>
    Complete,

    /// <summary>Some loss, gap, restart or late delivery was recorded; conclusions may be missing evidence.</summary>
    Degraded,

    /// <summary>A sensor the conclusion depends on was not delivering (unavailable, stopped or failed).</summary>
    Unavailable,
}

/// <summary>A conclusion from one behavioural rule about one process instance.</summary>
public sealed record BehaviourFinding(
    string RuleId,
    int RuleVersion,
    string Category,
    Severity Severity,
    Confidence Confidence,
    string SubjectProcess,
    DateTimeOffset ObservedAt,
    string Explanation,
    IReadOnlyList<IntelEvidence> Evidence,
    bool Weak,
    string IndependenceGroup)
{
    /// <summary>Stable fingerprint: the rule, its version, the subject and the events it rests on. Re-ingesting the same
    /// events produces the same fingerprint, which is how duplicate findings are recognised.</summary>
    public string Fingerprint
    {
        get
        {
            var events = string.Join(',', Evidence.Where(e => e.Kind is IntelEvidenceKind.Event or IntelEvidenceKind.Inspection).Select(e => e.Id).Order(StringComparer.Ordinal));
            var raw = $"{RuleId}|{RuleVersion}|{SubjectProcess}|{events}";
            return Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(raw)))[..32];
        }
    }
}

/// <summary>Alert lifecycle. Only an analyst (or an explicit request) moves an alert out of New/Open.</summary>
public enum AlertStatus
{
    /// <summary>Created, not yet looked at.</summary>
    New,

    /// <summary>Acknowledged.</summary>
    Open,

    /// <summary>Being investigated.</summary>
    Investigating,

    /// <summary>Closed as handled.</summary>
    Resolved,

    /// <summary>Closed as not a threat.</summary>
    Dismissed,
}

/// <summary>Allowed status changes.</summary>
public static class AlertTransitions
{
    /// <summary>Whether <paramref name="from"/> may change to <paramref name="to"/>.</summary>
    public static bool IsAllowed(AlertStatus from, AlertStatus to) => (from, to) switch
    {
        (AlertStatus.New, AlertStatus.Open or AlertStatus.Investigating or AlertStatus.Resolved or AlertStatus.Dismissed) => true,
        (AlertStatus.Open, AlertStatus.Investigating or AlertStatus.Resolved or AlertStatus.Dismissed) => true,
        (AlertStatus.Investigating, AlertStatus.Open or AlertStatus.Resolved or AlertStatus.Dismissed) => true,
        (AlertStatus.Resolved or AlertStatus.Dismissed, AlertStatus.Open) => true, // reopen
        _ => false,
    };
}

/// <summary>
/// The separate factors behind an alert. They are not folded into one number: severity says how bad the activity
/// would be if real, confidence how strongly the evidence supports it, and the rest qualify both.
/// </summary>
public sealed record RiskAssessment(
    Severity Severity,
    Confidence Confidence,
    int EvidenceCount,
    int IndependentGroups,
    string Reliability,
    TelemetryCompleteness Completeness,
    string Impact,
    IReadOnlyList<string> Explanation);

/// <summary>A persistent intelligence alert grouping findings about one incident.</summary>
public sealed record IntelAlert(
    Guid Id,
    string IncidentKey,
    string Title,
    string Description,
    AlertStatus Status,
    DateTimeOffset FirstObserved,
    DateTimeOffset LastObserved,
    RiskAssessment Assessment,
    IReadOnlyList<string> Processes,
    IReadOnlyList<string> Files,
    IReadOnlyList<string> Network,
    IReadOnlyList<BehaviourFinding> Findings,
    int Revision,
    string EngineVersion);

/// <summary>A change to an alert, kept as an append-only history.</summary>
public sealed record AlertHistoryEntry(Guid AlertId, int Revision, DateTimeOffset At, string Actor, string Change, string Detail);

/// <summary>How trustworthy a timeline entry's time is.</summary>
public enum TimingQuality
{
    /// <summary>The sensor's own timestamp, delivered in order.</summary>
    Source,

    /// <summary>The sensor's own timestamp, but the event arrived after later events had already been processed.</summary>
    LateArrival,

    /// <summary>No source time; the time LUAV received or produced the record.</summary>
    ReceivedOnly,
}

/// <summary>One row of an incident timeline.</summary>
public sealed record TimelineEntry(
    DateTimeOffset At,
    TimingQuality Timing,
    string Kind,
    string? Process,
    string Summary,
    string RecordId);

/// <summary>A process instance as recorded for investigations.</summary>
public sealed record ProcessRecord(
    string InstanceKey,
    int ProcessId,
    string? ParentKey,
    bool ParentObserved,
    string? ImagePath,
    string? CommandLine,
    string? UserSid,
    DateTimeOffset? Started,
    DateTimeOffset? Exited,
    bool IdentityUncertain,
    string? ImageSha256);

/// <summary>A normalized event kept because an alert or timeline refers to it.</summary>
public sealed record StoredEvent(
    Guid EventId,
    string SourceId,
    long Sequence,
    string Action,
    DateTimeOffset Timestamp,
    DateTimeOffset ReceivedAt,
    bool Late,
    string? ProcessKey,
    int? ProcessId,
    string Subject,
    string? Detail);

/// <summary>A recorded telemetry gap, restart, duplicate burst or loss.</summary>
public sealed record TelemetryGap(Guid Id, string SourceId, string Kind, DateTimeOffset At, long Count, string Detail);