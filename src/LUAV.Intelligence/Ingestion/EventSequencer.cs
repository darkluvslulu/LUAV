using LUAV.Domain.Intelligence;
using LUAV.Domain.Telemetry;

namespace LUAV.Intelligence.Ingestion;

/// <summary>An event released by the sequencer, with whether it arrived after later events were already released.</summary>
public readonly record struct SequencedEvent(SensorEvent Event, bool Late);

/// <summary>Limits and windows for <see cref="EventSequencer"/>.</summary>
public sealed record SequencerOptions
{
    /// <summary>How long an event is held so that events from other sensors with earlier source times can overtake it.</summary>
    public TimeSpan ReorderWindow { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Most events held for reordering; past this the oldest is released early (and later ones may be late).</summary>
    public int MaxBuffered { get; init; } = 8192;

    /// <summary>How many recent event ids and fingerprints are remembered for duplicate detection.</summary>
    public int DedupCapacity { get; init; } = 65_536;
}

/// <summary>
/// Puts events from independent sensors into source-time order, refuses duplicates and records what it could not
/// make whole: duplicates, late arrivals, sequence gaps and source restarts. Single-threaded: the engine calls it from
/// its one processing loop. Nothing is dropped silently: duplicates are counted, late events are still released
/// (flagged), and every irregularity becomes a <see cref="TelemetryGap"/>.
/// </summary>
public sealed class EventSequencer(SequencerOptions options)
{
    private readonly PriorityQueue<(SensorEvent Event, DateTimeOffset HeldAt), (long Ticks, long Order)> _buffer = new();
    private readonly BoundedSet _ids = new(options.DedupCapacity);
    private readonly BoundedSet _fingerprints = new(options.DedupCapacity);
    private readonly Dictionary<string, long> _lastSequence = new(StringComparer.Ordinal);
    private readonly List<TelemetryGap> _gaps = [];
    private DateTimeOffset _released = DateTimeOffset.MinValue;
    private long _order;

    /// <summary>Events currently held for reordering.</summary>
    public int Buffered => _buffer.Count;

    /// <summary>Duplicates refused since start.</summary>
    public long Duplicates { get; private set; }

    /// <summary>Events released after later events (still processed, flagged late).</summary>
    public long Late { get; private set; }

    /// <summary>Events released early because the reorder buffer was full.</summary>
    public long ForcedReleases { get; private set; }

    /// <summary>
    /// Accepts one event. Returns false for a duplicate (same event id, or same source-independent fingerprint: action,
    /// process id, source time and subject).
    /// </summary>
    public bool Accept(SensorEvent e, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (!_ids.Add(e.EventId.ToString("N")) || !_fingerprints.Add(Fingerprint(e)))
        {
            Duplicates++;
            _gaps.Add(Gap(e.SourceId, "duplicate", now, 1, $"Duplicate {e.Action} event {e.EventId} refused."));
            return false;
        }

        if (_lastSequence.TryGetValue(e.SourceId, out var last))
        {
            if (e.Sequence <= last)
            {
                // A source's pipeline numbers events from 1 each time it starts: a lower number means a restart.
                _gaps.Add(Gap(e.SourceId, "restart", now, 0, $"Sequence went from {last} to {e.Sequence}: the sensor restarted; events in between were not seen."));
            }
            else if (e.Sequence > last + 1)
            {
                // Sequence numbers are assigned before normalization, so a gap is "not delivered here": dropped,
                // rejected or deliberately filtered by the sensor. Health metrics say which; this records where.
                _gaps.Add(Gap(e.SourceId, "sequence-gap", now, e.Sequence - last - 1, $"{e.Sequence - last - 1} event(s) between {last} and {e.Sequence} were not delivered (dropped, rejected or filtered by the sensor)."));
            }
        }

        _lastSequence[e.SourceId] = e.Sequence;
        _buffer.Enqueue((e, now), (e.Timestamp.UtcTicks, _order++));
        return true;
    }

    /// <summary>
    /// Releases, in source-time order, every held event that has waited the reorder window. With
    /// <paramref name="all"/> everything is released (shutdown).
    /// </summary>
    public List<SequencedEvent> Release(DateTimeOffset now, bool all = false)
    {
        var output = new List<SequencedEvent>();
        while (_buffer.TryPeek(out var head, out _))
        {
            var full = _buffer.Count > options.MaxBuffered;
            if (!all && !full && now - head.HeldAt < options.ReorderWindow)
            {
                break;
            }

            if (full)
            {
                ForcedReleases++;
            }

            _buffer.Dequeue();
            var late = head.Event.Timestamp < _released;
            if (late)
            {
                Late++;
                _gaps.Add(Gap(head.Event.SourceId, "late", now, 1, $"{head.Event.Action} event with source time {head.Event.Timestamp:O} arrived after events up to {_released:O} were processed."));
            }
            else
            {
                _released = head.Event.Timestamp;
            }

            output.Add(new SequencedEvent(head.Event, late));
        }

        return output;
    }

    /// <summary>Takes the irregularities recorded since the last call.</summary>
    public List<TelemetryGap> TakeGaps()
    {
        var g = new List<TelemetryGap>(_gaps);
        _gaps.Clear();
        return g;
    }

    /// <summary>Source-independent fingerprint of one occurrence.</summary>
    public static string Fingerprint(SensorEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        var subject = e switch
        {
            ProcessEvent p => p.ImagePath ?? string.Empty,
            FileEvent f => f.Path + "|" + f.NewPath,
            RegistryEvent r => r.KeyPath + "|" + r.ValueName,
            NetworkEvent n => n.Local + "|" + n.Remote + "|" + n.Transport,
            ImageLoadEvent i => i.Path + "|" + i.ImageBase,
            _ => string.Empty,
        };
        return $"{(int)e.Action}|{e.Process?.ProcessId}|{e.Process?.SequenceNumber}|{e.Timestamp.UtcTicks}|{subject}";
    }

    private static TelemetryGap Gap(string source, string kind, DateTimeOffset at, long count, string detail) =>
        new(Guid.CreateVersion7(at), source, kind, at, count, detail);

    /// <summary>A set that forgets its oldest entries beyond a capacity.</summary>
    private sealed class BoundedSet(int capacity)
    {
        private readonly HashSet<string> _set = new(StringComparer.Ordinal);
        private readonly Queue<string> _order = new();

        public bool Add(string key)
        {
            if (!_set.Add(key))
            {
                return false;
            }

            _order.Enqueue(key);
            if (_order.Count > capacity)
            {
                _set.Remove(_order.Dequeue());
            }

            return true;
        }
    }
}