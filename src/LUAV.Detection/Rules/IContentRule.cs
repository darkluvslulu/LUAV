using LUAV.Domain.Detection;
using LUAV.Domain.Files;

namespace LUAV.Detection.Rules;

/// <summary>A static rule evaluated over a file's content. Must be deterministic and side-effect free.</summary>
public interface IContentRule
{
    /// <summary>Stable id.</summary>
    string RuleId { get; }

    /// <summary>Rule version.</summary>
    int Version { get; }

    /// <summary>Returns a detection, or null if the rule does not match.</summary>
    DetectionResult? Evaluate(FileIdentity file, ReadOnlySpan<byte> content);
}