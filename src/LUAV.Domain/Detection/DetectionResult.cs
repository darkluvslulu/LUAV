using LUAV.Domain.Results;

namespace LUAV.Domain.Detection;

/// <summary>
/// One evidence-backed finding produced by a detection rule. A detection is not a verdict; it must always
/// reference at least one piece of evidence and explain itself.
/// </summary>
public sealed record DetectionResult
{
    private DetectionResult(string ruleId, int ruleVersion, Severity severity, Confidence confidence, string explanation, IReadOnlyList<EvidenceReference> evidence)
    {
        RuleId = ruleId;
        RuleVersion = ruleVersion;
        Severity = severity;
        Confidence = confidence;
        Explanation = explanation;
        Evidence = evidence;
    }

    /// <summary>Stable rule identifier, e.g. <c>static.eicar</c>.</summary>
    public string RuleId { get; }

    /// <summary>Rule version, so stored detections can be traced to the rule logic that produced them.</summary>
    public int RuleVersion { get; }

    /// <summary>Severity.</summary>
    public Severity Severity { get; }

    /// <summary>Confidence.</summary>
    public Confidence Confidence { get; }

    /// <summary>Human-readable explanation of why the rule fired.</summary>
    public string Explanation { get; }

    /// <summary>Supporting evidence; never empty.</summary>
    public IReadOnlyList<EvidenceReference> Evidence { get; }

    /// <summary>Rule category (e.g. <c>test-file</c>, <c>malware</c>, <c>pe-structure</c>, <c>signature</c>).</summary>
    public string Category { get; private init; } = "general";

    /// <summary>Creates a validated detection.</summary>
    public static Result<DetectionResult> Create(
        string ruleId,
        int ruleVersion,
        Severity severity,
        Confidence confidence,
        string explanation,
        IReadOnlyList<EvidenceReference> evidence,
        string category = "general")
    {
        if (string.IsNullOrWhiteSpace(ruleId) || ruleId.Length > 128)
        {
            return Error.Validation("detection.rule_id.invalid", "Rule id is required and at most 128 characters.");
        }

        if (ruleVersion < 1)
        {
            return Error.Validation("detection.rule_version.invalid", "Rule version must be at least 1.");
        }

        if (!Enum.IsDefined(severity))
        {
            return Error.Validation("detection.severity.invalid", "Unknown severity.");
        }

        if (string.IsNullOrWhiteSpace(explanation))
        {
            return Error.Validation("detection.explanation.empty", "A detection must explain itself.");
        }

        if (evidence is null || evidence.Count == 0 || evidence.Any(e => e is null))
        {
            return Error.Validation("detection.evidence.empty", "A detection must reference at least one piece of evidence.");
        }

        if (string.IsNullOrWhiteSpace(category) || category.Length > 64)
        {
            return Error.Validation("detection.category.invalid", "Category is required and at most 64 characters.");
        }

        return new DetectionResult(ruleId, ruleVersion, severity, confidence, explanation, [.. evidence]) { Category = category };
    }
}