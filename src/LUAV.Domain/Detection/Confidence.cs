using System.Globalization;

using LUAV.Domain.Results;

namespace LUAV.Domain.Detection;

/// <summary>How likely a detection is a true positive, in [0, 1]. Independent of <see cref="Severity"/>.</summary>
public readonly record struct Confidence : IComparable<Confidence>
{
    private Confidence(double value) => Value = value;

    /// <summary>Probability-like value in [0, 1].</summary>
    public double Value { get; }

    /// <summary>Coarse band for display.</summary>
    public ConfidenceBand Band => Value switch
    {
        >= 0.9 => ConfidenceBand.High,
        >= 0.6 => ConfidenceBand.Medium,
        _ => ConfidenceBand.Low,
    };

    /// <summary>Creates a validated confidence.</summary>
    public static Result<Confidence> Create(double value) =>
        double.IsFinite(value) && value is >= 0 and <= 1
            ? new Confidence(value)
            : Error.Validation("confidence.range", "Confidence must be a finite number between 0 and 1.");

    /// <inheritdoc />
    public int CompareTo(Confidence other) => Value.CompareTo(other.Value);

    /// <inheritdoc />
    public override string ToString() => Value.ToString("0.00", CultureInfo.InvariantCulture);

    /// <summary>Less-than.</summary>
    public static bool operator <(Confidence left, Confidence right) => left.CompareTo(right) < 0;

    /// <summary>Greater-than.</summary>
    public static bool operator >(Confidence left, Confidence right) => left.CompareTo(right) > 0;

    /// <summary>Less-or-equal.</summary>
    public static bool operator <=(Confidence left, Confidence right) => left.CompareTo(right) <= 0;

    /// <summary>Greater-or-equal.</summary>
    public static bool operator >=(Confidence left, Confidence right) => left.CompareTo(right) >= 0;
}

/// <summary>Display band of a <see cref="Confidence"/>.</summary>
public enum ConfidenceBand
{
    /// <summary>Below 0.6.</summary>
    Low,

    /// <summary>0.6 to below 0.9.</summary>
    Medium,

    /// <summary>0.9 and above.</summary>
    High,
}