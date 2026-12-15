using LUAV.Domain.Telemetry;

namespace LUAV.Core.Lineage;

/// <summary>
/// Builds process lineage from normalised process events. Memory is bounded: at most
/// <c>maxLive</c> running processes and <c>maxExited</c> recently exited ones are indexed.
/// Thread-safe.
/// </summary>
public sealed class ProcessLineageTracker
{
    private readonly Lock _gate = new();
    private readonly Dictionary<int, ProcessNode> _live = [];
    private readonly LinkedList<ProcessNode> _liveOrder = new();
    private readonly Dictionary<ProcessNode, LinkedListNode<ProcessNode>> _liveIndex = [];
    private readonly Queue<ProcessNode> _exited = new();
    private readonly int _maxLive;
    private readonly int _maxExited;

    /// <summary>Creates a tracker.</summary>
    public ProcessLineageTracker(int maxLive = 8192, int maxExited = 4096)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxLive, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxExited, 0);
        _maxLive = maxLive;
        _maxExited = maxExited;
    }

    /// <summary>Running processes currently indexed.</summary>
    public int LiveCount
    {
        get
        {
            lock (_gate)
            {
                return _live.Count;
            }
        }
    }

    /// <summary>Live entries evicted because the bound was reached (a sign of missed stop events).</summary>
    public long EvictedLive { get; private set; }

    /// <summary>Applies an event. Non-process events are ignored.</summary>
    public void Apply(SensorEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (e is not ProcessEvent pe || pe.Process is not { } subject)
        {
            return;
        }

        var pid = subject.ProcessId;

        lock (_gate)
        {
            switch (e.Action)
            {
                case EventAction.ProcessStart:
                    Start(subject with { StartTime = subject.StartTime ?? pe.Timestamp }, pe);
                    break;
                case EventAction.ProcessStop:
                    Stop(subject, pe.Timestamp);
                    break;
            }
        }
    }

    /// <summary>Returns the running process with this id, if tracked.</summary>
    public ProcessNode? GetLive(int processId)
    {
        lock (_gate)
        {
            return _live.GetValueOrDefault(processId);
        }
    }

    /// <summary>
    /// Returns the chain from the process up through its observed ancestors (process first).
    /// Stops at the first unobserved parent or after <paramref name="maxDepth"/> entries.
    /// </summary>
    public IReadOnlyList<ProcessNode> GetAncestry(int processId, int maxDepth = 32)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxDepth, 1);
        var result = new List<ProcessNode>();
        lock (_gate)
        {
            for (var n = _live.GetValueOrDefault(processId); n is not null && result.Count < maxDepth; n = n.Parent)
            {
                result.Add(n);
            }
        }

        return result;
    }

    private void Start(ProcessIdentity identity, ProcessEvent e)
    {
        var pid = identity.ProcessId;
        var startedAt = identity.StartTime!.Value;
        if (_live.TryGetValue(pid, out var previous))
        {
            // PID reused without an observed stop: the earlier instance must have exited.
            RemoveLive(previous, exitedAt: null);
        }

        ProcessNode? parent = null;
        // The parent must have started before the child and, when the sensor reports the parent's identity
        // (start time or sequence number), be that exact instance: a PID alone is never trusted.
        if (e.Parent is { } p && _live.TryGetValue(p.ProcessId, out var candidate) && candidate.StartedAt <= startedAt && !ProvablyDifferent(candidate.Identity, p))
        {
            parent = candidate;
        }

        var node = new ProcessNode(identity, e.Parent?.ProcessId, parent, e.ImagePath, startedAt);
        _live[pid] = node;
        _liveIndex[node] = _liveOrder.AddLast(node);

        if (_live.Count > _maxLive)
        {
            RemoveLive(_liveOrder.First!.Value, exitedAt: null);
            EvictedLive++;
        }
    }

    private void Stop(ProcessIdentity subject, DateTimeOffset at)
    {
        // Remove only the instance the stop refers to. If both sides carry identity evidence and it differs,
        // the stop belongs to an earlier instance of a reused PID and must not remove the current one.
        if (_live.TryGetValue(subject.ProcessId, out var node) && !ProvablyDifferent(node.Identity, subject))
        {
            RemoveLive(node, at);
        }
    }

    /// <summary>True when identity evidence on both sides shows two different instances.</summary>
    internal static bool ProvablyDifferent(ProcessIdentity known, ProcessIdentity reported)
    {
        if (known.ProcessId != reported.ProcessId)
        {
            return true;
        }

        if (known.SequenceNumber is { } a && reported.SequenceNumber is { } b)
        {
            return a != b;
        }

        return known.StartTime is { } s && reported.StartTime is { } t && s != t;
    }

    private void RemoveLive(ProcessNode node, DateTimeOffset? exitedAt)
    {
        _live.Remove(node.ProcessId);
        _liveOrder.Remove(_liveIndex[node]);
        _liveIndex.Remove(node);
        node.ExitedAt = exitedAt;

        if (_maxExited == 0)
        {
            return;
        }

        _exited.Enqueue(node);
        while (_exited.Count > _maxExited)
        {
            _exited.Dequeue();
        }
    }
}