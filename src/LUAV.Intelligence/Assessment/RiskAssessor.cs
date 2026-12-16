using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;
using LUAV.Domain.Intelligence;
using LUAV.Domain.Telemetry;

namespace LUAV.Intelligence.Assessment;

/// <summary>
/// Explainable assessment of an alert's findings (methodology in docs/architecture/INTELLIGENCE.md). Severity,
/// confidence, evidence count, reliability, completeness and impact are reported separately; none of them is hidden in
/// another. Confidence is a combination rule, not a calibrated probability.
/// </summary>
public static class RiskAssessor
{
    /// <summary>Highest combined confidence the engine will state without calibration data.</summary>
    public const double ConfidenceCap = 0.95;

    /// <summary>Category of findings derived from other findings (excluded from the combination to avoid double counting).</summary>
    public const string ChainCategory = "chain";

    private static readonly Dictionary<string, string> ImpactByCategory = new(StringComparer.Ordinal)
    {
        ["execution"] = "code execution",
        ["execution.location"] = "code execution",
        ["lineage"] = "code execution",
        ["script"] = "code execution",
        ["module"] = "code loaded into a process",
        ["persistence"] = "persistence across restarts",
        ["network"] = "network communication",
        ["impact.files"] = "changes to user files",
    };

    /// <summary>Event kinds whose telemetry a category's conclusions depend on.</summary>
    public static IEnumerable<SensorEventKind> KindsFor(IEnumerable<BehaviourFinding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);
        var kinds = new HashSet<SensorEventKind> { SensorEventKind.Process };
        foreach (var f in findings)
        {
            switch (f.Category)
            {
                case "module":
                    kinds.Add(SensorEventKind.Image);
                    break;
                case "persistence":
                    kinds.Add(SensorEventKind.Registry);
                    break;
                case "network":
                    kinds.Add(SensorEventKind.Network);
                    break;
                case "impact.files":
                case "execution":
                    kinds.Add(SensorEventKind.File);
                    break;
            }
        }

        return kinds;
    }

    /// <summary>Assesses a set of findings about one incident.</summary>
    /// <param name="findings">All findings of the incident, weak and chain findings included.</param>
    /// <param name="completeness">Telemetry completeness over the incident's time span.</param>
    /// <param name="completenessReasons">Records behind a non-complete result.</param>
    /// <param name="subjectSignature">Signature of the primary subject's image, when a valid inspection has one.</param>
    /// <param name="uncertainIdentity">Whether any subject process was inferred rather than observed starting.</param>
    public static RiskAssessment Assess(IReadOnlyList<BehaviourFinding> findings, TelemetryCompleteness completeness, IReadOnlyList<TelemetryGap> completenessReasons, SignatureInfo? subjectSignature, bool uncertainIdentity)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(completenessReasons);
        var why = new List<string>();
        var basis = findings.Where(f => f.Category != ChainCategory).ToList();

        // One contribution per independence group: several findings in a group are one indicator seen several ways.
        var groups = basis.GroupBy(f => f.IndependenceGroup, StringComparer.Ordinal)
            .Select(g => (Group: g.Key, Weak: g.All(f => f.Weak), Value: g.Max(f => f.Weak ? f.Confidence.Value * 0.5 : f.Confidence.Value)))
            .ToList();
        var miss = 1.0;
        foreach (var g in groups)
        {
            miss *= 1 - g.Value;
            why.Add($"{g.Group}: {(g.Weak ? "weak, counted at half" : "counted")} {g.Value:0.00}");
        }

        var confidence = Math.Min(1 - miss, ConfidenceCap);
        why.Add($"Combined as 1 − Π(1 − c) over {groups.Count} independent group(s) = {confidence:0.00} (cap {ConfidenceCap}; not a calibrated probability).");

        var strong = basis.Where(f => !f.Weak).ToList();
        var malicious = strong.Any(f => f.Category is "execution" or "module" && f.Severity >= Severity.High);
        if (subjectSignature is { Status: SignatureStatus.Valid } sig && !malicious)
        {
            confidence *= 0.8;
            why.Add($"Image validly signed by {sig.Publisher ?? "a trusted publisher"}: confidence × 0.8. A signature does not override flagged content.");
        }
        else if (subjectSignature is { Status: SignatureStatus.Valid } && malicious)
        {
            why.Add("Image is validly signed, but M5 flagged content: the signature does not reduce confidence.");
        }

        var severity = strong.Count > 0 ? strong.Max(f => f.Severity) : Severity.Low;
        var strongGroups = strong.Select(f => f.IndependenceGroup).Distinct(StringComparer.Ordinal).Count();
        if (strongGroups >= 2 && severity < Severity.High)
        {
            severity++;
            why.Add($"{strongGroups} independent non-weak indicators: severity raised one level to {severity}.");
        }

        if (strong.Count == 0 && findings.Any(f => f.Category == ChainCategory))
        {
            severity = Severity.Medium;
            why.Add("Only weak indicators, combined by the multi-stage rule: severity Medium.");
        }

        var reliability = new List<string>();
        if (uncertainIdentity)
        {
            reliability.Add("a process was inferred from activity (its start was not observed)");
        }

        if (basis.Any(f => f.Explanation.Contains("(partial key path)", StringComparison.Ordinal)))
        {
            reliability.Add("a registry key path is partial");
        }

        switch (completeness)
        {
            case TelemetryCompleteness.Degraded:
                why.Add($"Telemetry degraded in this window ({string.Join("; ", completenessReasons.Take(3).Select(r => $"{r.SourceId} {r.Kind}"))}): evidence may be missing; confidence is not raised or lowered for it.");
                break;
            case TelemetryCompleteness.Unavailable:
                why.Add("A sensor this conclusion depends on was not delivering: absence of further evidence means nothing.");
                break;
        }

        var impact = string.Join(", ", basis.Select(f => ImpactByCategory.GetValueOrDefault(f.Category, f.Category)).Distinct(StringComparer.Ordinal));
        var evidenceCount = findings.SelectMany(f => f.Evidence).Select(e => (e.Kind, e.Id)).Distinct().Count();
        return new RiskAssessment(severity, Confidence.Create(Math.Round(confidence, 3)).Value, evidenceCount, groups.Count,
            reliability.Count == 0 ? "observed telemetry and inspections" : "reduced: " + string.Join("; ", reliability),
            completeness, impact.Length == 0 ? "unknown" : impact, why);
    }
}