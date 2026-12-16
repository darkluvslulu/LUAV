using LUAV.Detection.Rules;
using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;

namespace LUAV.Detection.Inspection;

/// <summary>
/// Decides the verdict from what actually happened. Deterministic and documented in
/// docs/architecture/STATIC_INSPECTION.md ("Verdict"). Order of precedence:
/// <list type="number">
/// <item>Failed — the file could not be read or hashed: nothing about its content is known.</item>
/// <item>Incomplete — the file changed during inspection: every content-derived result is void.</item>
/// <item>Malicious — a definitive rule matched (exact hash, exact content, malicious-verdict YARA rule), even if another
/// stage failed (the match itself is sound; the failed stage is listed).</item>
/// <item>Incomplete — any analysis stage failed or hit a limit; a partial look cannot be called clean.</item>
/// <item>Suspicious — any non-definitive detection.</item>
/// <item>Unknown — exactly one strong indicator (not enough to suspect, too much to call clean).</item>
/// <item>Unsupported — no structural analysis exists for the format and no pattern rules ran over it.</item>
/// <item>Clean — every applicable stage completed and nothing was found.</item>
/// </list>
/// </summary>
public static class VerdictPolicy
{
    /// <summary>Stages that cannot have run successfully if any of these failed (nothing is known).</summary>
    private static readonly InspectionStage[] Foundational = [InspectionStage.Validation, InspectionStage.Identity, InspectionStage.Hashing];

    /// <summary>The decision.</summary>
    public static (InspectionVerdict Verdict, Confidence? Confidence, string Reason) Decide(
        IReadOnlyList<StageResult> stages,
        IReadOnlyList<RuleOutcome> outcomes,
        IReadOnlyList<Finding> findings,
        FileFormat format,
        bool changedDuringInspection)
    {
        ArgumentNullException.ThrowIfNull(stages);
        ArgumentNullException.ThrowIfNull(outcomes);
        ArgumentNullException.ThrowIfNull(findings);

        var foundational = stages.FirstOrDefault(s => Foundational.Contains(s.Stage) && s.Status != StageStatus.Completed);
        if (foundational is not null)
        {
            return (foundational.Status == StageStatus.LimitReached ? InspectionVerdict.Incomplete : InspectionVerdict.Failed, null,
                $"{foundational.Stage} {(foundational.Status == StageStatus.LimitReached ? "stopped by a limit" : "failed")}: {foundational.Detail}");
        }

        if (changedDuringInspection)
        {
            var detail = stages.FirstOrDefault(s => s.Stage == InspectionStage.StabilityCheck)?.Detail;
            return (InspectionVerdict.Incomplete, null, $"File changed during inspection; results invalidated. {detail}".TrimEnd());
        }

        var definitive = outcomes.Where(o => o.Definitive).ToList();
        var broken = stages.Where(s => s.Status is StageStatus.Failed or StageStatus.LimitReached && s.Stage != InspectionStage.Persistence).ToList();
        if (definitive.Count > 0)
        {
            var top = definitive.MaxBy(o => o.Detection.Confidence.Value)!;
            var tail = broken.Count > 0 ? $" (incomplete stages: {string.Join(", ", broken.Select(b => b.Stage))})" : string.Empty;
            return (InspectionVerdict.Malicious, top.Detection.Confidence, $"{top.Detection.RuleId}: {top.Detection.Explanation}{tail}");
        }

        if (broken.Count > 0)
        {
            var b = broken[0];
            return (InspectionVerdict.Incomplete, null,
                $"{b.Stage} {(b.Status == StageStatus.LimitReached ? "stopped by a limit" : "failed")}: {b.Detail}" + (outcomes.Count > 0 ? $"; {outcomes.Count} detection(s) recorded." : string.Empty));
        }

        if (outcomes.Count > 0)
        {
            var top = outcomes.MaxBy(o => (o.Detection.Severity, o.Detection.Confidence.Value))!;
            return (InspectionVerdict.Suspicious, top.Detection.Confidence, $"{top.Detection.RuleId}: {top.Detection.Explanation}");
        }

        var strong = IndependentIndicatorsRule.StrongGroups(findings);
        if (strong.Count == 1)
        {
            return (InspectionVerdict.Unknown, null, $"One indicator ({strong[0].Key}: {strong[0].First().Description}); not enough to call the file suspicious or clean.");
        }

        var unavailable = stages.Where(s => s.Status == StageStatus.Unavailable).Select(s => s.Stage).ToList();
        var yaraRan = stages.Any(s => s.Stage == InspectionStage.YaraScan && s.Status == StageStatus.Completed);
        if (!FormatIdentifier.HasStructuralAnalysis(format) && !yaraRan)
        {
            return (InspectionVerdict.Unsupported, null,
                $"Format {format} has no structural analysis and no YARA-X rules ran over it; hashed and checked against known hashes only.");
        }

        var note = unavailable.Count > 0 ? $" Not available: {string.Join(", ", unavailable)}." : string.Empty;
        return (InspectionVerdict.Clean, null, $"All applicable stages completed; no indicators found.{note}");
    }
}