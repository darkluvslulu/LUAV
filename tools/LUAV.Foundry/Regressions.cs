namespace LUAV.Foundry;

/// <summary>
/// Compares a cycle's metrics with the median of the last verified cycles on this machine. A metric
/// regresses only if it exceeds the baseline by BOTH a ratio and an absolute floor. These tolerances are
/// noise filters for a developer workstation, not product targets; they are documented in
/// docs/development/FOUNDRY.md and may be tightened once enough history exists to measure variance.
/// </summary>
internal static class RegressionDetector
{
    /// <summary>Minimum verified cycles before any baseline is used.</summary>
    public const int MinimumHistory = 3;

    private const int Window = 5;

    public static readonly IReadOnlyDictionary<string, (double Ratio, double Floor)> Rules = new Dictionary<string, (double, double)>(StringComparer.Ordinal)
    {
        ["runtime.startup_ms"] = (1.5, 500),
        ["runtime.peak_private_mb"] = (1.25, 20),
        ["runtime.avg_cpu_percent"] = (2.0, 1.0),
        ["runtime.io_write_kb"] = (2.0, 512),
        // Static inspection (M5). Lower is better for both; noise floors absorb disk-cache and timer jitter on a
        // developer machine. Throughput metrics are recorded but not gated (higher is better; not modelled here).
        ["inspection.pe_inspect_ms"] = (2.0, 5),
        ["inspection.cancel_ms"] = (3.0, 100),
        ["tests.seconds"] = (1.5, 5),
    };

    public static IReadOnlyList<Regression> Detect(IReadOnlyList<Metric> current, IEnumerable<IReadOnlyList<Metric>> verifiedHistory)
    {
        var history = verifiedHistory.TakeLast(Window).ToList();
        var found = new List<Regression>();
        foreach (var m in current)
        {
            if (!Rules.TryGetValue(m.Name, out var rule))
            {
                continue;
            }

            var past = history.SelectMany(h => h.Where(x => x.Name == m.Name)).Select(x => x.Value).ToList();
            if (past.Count < MinimumHistory)
            {
                continue;
            }

            var baseline = Median(past);
            if (m.Value > baseline * rule.Ratio && m.Value - baseline > rule.Floor)
            {
                found.Add(new Regression(m.Name, m.Value, baseline, $"> {rule.Ratio}x baseline and > +{rule.Floor} {m.Unit}"));
            }
        }

        return found;
    }

    public static double Median(IReadOnlyList<double> values)
    {
        var sorted = values.Order().ToList();
        var mid = sorted.Count / 2;
        return sorted.Count % 2 == 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
    }
}