using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;
using LUAV.Domain.Intelligence;
using LUAV.Domain.Telemetry;
using LUAV.Intelligence.Correlation;
using LUAV.Intelligence.Graph;

namespace LUAV.Intelligence.Rules;

/// <summary>Everything a behavioural rule declares about itself (reviewed with the rule, shown in reports).</summary>
public sealed record BehaviourRuleDescriptor(
    string Id,
    int Version,
    string Name,
    string Description,
    string Category,
    Severity Severity,
    IReadOnlyList<EventAction> RequiredEvents,
    string RequiredEvidence,
    TimeSpan Window,
    string ConfidenceMethod,
    string FalsePositives,
    IReadOnlyList<string> Fixtures);

/// <summary>What caused a rule evaluation.</summary>
public abstract record RuleTrigger(DateTimeOffset At);

/// <summary>A sequenced event, attributed to a process instance.</summary>
public sealed record EventTrigger(SensorEvent Event, bool Late, ProcessInstance Process) : RuleTrigger(Event.Timestamp);

/// <summary>An M5 inspection finished for a path that running processes use as image or module.</summary>
public sealed record InspectionTrigger(string Path, InspectionResult Result, IReadOnlyList<ProcessInstance> Images, IReadOnlyList<ProcessInstance> Loaders, DateTimeOffset Completed)
    : RuleTrigger(Completed);

/// <summary>Read-only view of correlation state for rules.</summary>
public sealed class RuleContext
{
    internal RuleContext(ProcessGraph graph, FileIntelligence files, Func<string, FileActivityWindow?> activity, Func<string, IReadOnlyList<BehaviourFinding>> findings, INetworkIndicators? indicators, Func<string, Guid?> lastStartEvent)
    {
        Graph = graph;
        Files = files;
        Activity = activity;
        FindingsFor = findings;
        Indicators = indicators;
        StartEventOf = lastStartEvent;
    }

    /// <summary>Process instances.</summary>
    public ProcessGraph Graph { get; }

    /// <summary>File telemetry and inspections by path.</summary>
    public FileIntelligence Files { get; }

    /// <summary>File activity window of a process instance, or null.</summary>
    public Func<string, FileActivityWindow?> Activity { get; }

    /// <summary>Findings already recorded for a process instance (including weak ones).</summary>
    public Func<string, IReadOnlyList<BehaviourFinding>> FindingsFor { get; }

    /// <summary>Local network indicators, when configured.</summary>
    public INetworkIndicators? Indicators { get; }

    /// <summary>Start event id of an instance, when observed.</summary>
    public Func<string, Guid?> StartEventOf { get; }
}

/// <summary>A deterministic behavioural rule over observed and correlated evidence.</summary>
public interface IBehaviourRule
{
    /// <summary>The rule's declaration.</summary>
    BehaviourRuleDescriptor Descriptor { get; }

    /// <summary>Findings for this trigger; usually none.</summary>
    IEnumerable<BehaviourFinding> Evaluate(RuleTrigger trigger, RuleContext context);
}

/// <summary>Helpers shared by rules.</summary>
internal static class Ev
{
    public static IntelEvidence Event(Guid id, EvidenceNature nature, DateTimeOffset at, string note) =>
        IntelEvidence.Create(IntelEvidenceKind.Event, id.ToString(), nature, at, note).Value;

    public static IntelEvidence Inspection(InspectionResult r, string note) =>
        IntelEvidence.Create(IntelEvidenceKind.Inspection, r.ScanId.ToString(), EvidenceNature.Observed, r.CompletedAt, note).Value;

    public static IntelEvidence Process(ProcessInstance p, EvidenceNature nature, string note) =>
        IntelEvidence.Create(IntelEvidenceKind.Process, p.Key, nature, p.Started, note).Value;

    public static BehaviourFinding Finding(BehaviourRuleDescriptor d, Severity severity, double confidence, ProcessInstance subject, DateTimeOffset at, string explanation, List<IntelEvidence> evidence, bool weak = false, string? group = null) =>
        new(d.Id, d.Version, d.Category, severity, LUAV.Domain.Detection.Confidence.Create(Math.Clamp(confidence, 0, 1)).Value, subject.Key, at,
            explanation.Length <= 1000 ? explanation : explanation[..999] + "…", evidence, weak, group ?? d.Category);

    public static bool Flagged(InspectionResult? r) => r is { Verdict: InspectionVerdict.Malicious or InspectionVerdict.Suspicious };

    /// <summary>Folders ordinary users can write to, where downloaded or dropped programs land.</summary>
    public static bool UserWritable(string? path) => path is not null && (
        path.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\AppData\Roaming\", StringComparison.OrdinalIgnoreCase));

    /// <summary>Installed-software locations (writable only by administrators on a default system).</summary>
    public static bool Installed(string? path) => path is not null && (
        path.Contains(@"\Program Files\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Program Files (x86)\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Windows\System32\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Windows\SysWOW64\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\Windows\WinSxS\", StringComparison.OrdinalIgnoreCase));

    public static string Name(string? path) => path is null ? "?" : System.IO.Path.GetFileName(path);
}