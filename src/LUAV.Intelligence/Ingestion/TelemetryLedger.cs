using LUAV.Domain.Intelligence;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

namespace LUAV.Intelligence.Ingestion;

/// <summary>
/// Remembers when each sensor lost, dropped, restarted or delivered late, and whether it was delivering at all, so a
/// conclusion can say how complete the telemetry behind it was. Missing telemetry is never read as "nothing happened".
/// </summary>
public sealed class TelemetryLedger(int maxRecords = 10_000)
{
    // Kinds that mean events may be missing. "duplicate" does not (the event was seen); "sequence-gap" alone does not
    // either, because sensors filter by design; real loss shows up in the health counters recorded as "dropped"/"lost".
    private static readonly HashSet<string> LossKinds = new(StringComparer.Ordinal) { "dropped", "lost", "restart", "late", "intel-queue-drop", "not-delivering" };

    private readonly LinkedList<TelemetryGap> _records = new();
    private readonly Dictionary<string, SensorEventKind> _kindBySource = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (long Dropped, long Lost, SensorHealthState State)> _health = new(StringComparer.Ordinal);
    private readonly List<TelemetryGap> _new = [];

    /// <summary>Learns which event kind a source delivers (from the events themselves).</summary>
    public void Observe(SensorEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        _kindBySource.TryAdd(e.SourceId, e.Kind);
    }

    /// <summary>Records irregularities found by the sequencer or the engine.</summary>
    public void Record(IEnumerable<TelemetryGap> gaps)
    {
        ArgumentNullException.ThrowIfNull(gaps);
        foreach (var g in gaps)
        {
            Add(g);
        }
    }

    /// <summary>
    /// Compares sensor health with the previous report: new drops or provider losses, and sensors that are not
    /// delivering, become records.
    /// </summary>
    public void RecordHealth(IEnumerable<SensorHealthReport> reports, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(reports);
        foreach (var r in reports)
        {
            var dropped = r.Metrics.Dropped;
            var lost = r.Metrics.Lost ?? 0;
            if (_health.TryGetValue(r.SourceId, out var before))
            {
                if (dropped > before.Dropped)
                {
                    Add(new TelemetryGap(Guid.CreateVersion7(now), r.SourceId, "dropped", now, dropped - before.Dropped, $"{dropped - before.Dropped} event(s) dropped by the sensor queue."));
                }

                if (lost > before.Lost)
                {
                    Add(new TelemetryGap(Guid.CreateVersion7(now), r.SourceId, "lost", now, lost - before.Lost, $"{lost - before.Lost} event(s) lost by the Windows trace session."));
                }
            }

            var delivering = r.State is SensorHealthState.Healthy or SensorHealthState.Degraded;
            if (!delivering && (!_health.TryGetValue(r.SourceId, out var prior) || prior.State != r.State))
            {
                Add(new TelemetryGap(Guid.CreateVersion7(now), r.SourceId, "not-delivering", now, 0, $"Sensor is {r.State}: {r.Reason ?? "no reason given"}."));
            }

            _health[r.SourceId] = (dropped, lost, r.State);
        }
    }

    /// <summary>
    /// Completeness of the given kinds of telemetry over a window. Unavailable if a sensor for one of the kinds is not
    /// delivering now; Degraded if any loss-type record falls in the window (with a margin for reporting delay).
    /// </summary>
    public (TelemetryCompleteness Completeness, IReadOnlyList<TelemetryGap> Reasons) Assess(IEnumerable<SensorEventKind> kinds, DateTimeOffset from, DateTimeOffset to)
    {
        ArgumentNullException.ThrowIfNull(kinds);
        var wanted = kinds.ToHashSet();
        var sources = _kindBySource.Where(k => wanted.Contains(k.Value)).Select(k => k.Key).ToHashSet(StringComparer.Ordinal);
        var down = _health.Where(h => sources.Contains(h.Key) && h.Value.State is not (SensorHealthState.Healthy or SensorHealthState.Degraded)).ToList();
        var margin = TimeSpan.FromSeconds(30);
        var reasons = _records.Where(g => LossKinds.Contains(g.Kind) && (sources.Contains(g.SourceId) || g.SourceId == IntelligenceCore.SourceId)
            && g.At >= from - margin && g.At <= to + margin).Take(20).ToList();
        if (down.Count > 0)
        {
            return (TelemetryCompleteness.Unavailable, reasons);
        }

        // A kind no source has ever delivered is not evidence of quiet: it is missing visibility.
        if (wanted.Any(k => !_kindBySource.ContainsValue(k)))
        {
            return (TelemetryCompleteness.Degraded, reasons);
        }

        return (reasons.Count > 0 ? TelemetryCompleteness.Degraded : TelemetryCompleteness.Complete, reasons);
    }

    /// <summary>Records added since the last call (for persistence).</summary>
    public List<TelemetryGap> TakeNew()
    {
        var n = new List<TelemetryGap>(_new);
        _new.Clear();
        return n;
    }

    /// <summary>Totals by kind since start (for health and Foundry).</summary>
    public IReadOnlyDictionary<string, long> Totals { get; } = new Dictionary<string, long>(StringComparer.Ordinal);

    private void Add(TelemetryGap g)
    {
        _records.AddLast(g);
        if (_records.Count > maxRecords)
        {
            _records.RemoveFirst();
        }

        _new.Add(g);
        var totals = (Dictionary<string, long>)Totals;
        totals[g.Kind] = totals.GetValueOrDefault(g.Kind) + Math.Max(1, g.Count);
    }
}