namespace LUAV.Domain.Detection;

/// <summary>Impact if a detection is a true positive. Independent of <see cref="Confidence"/>.</summary>
public enum Severity
{
    /// <summary>Informational; no action expected.</summary>
    Informational = 0,

    /// <summary>Low impact.</summary>
    Low = 1,

    /// <summary>Medium impact.</summary>
    Medium = 2,

    /// <summary>High impact.</summary>
    High = 3,

    /// <summary>Critical impact.</summary>
    Critical = 4,
}