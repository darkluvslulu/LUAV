using LUAV.Domain.Intelligence;
using LUAV.Domain.Telemetry;

namespace LUAV.Intelligence.Graph;

/// <summary>One process instance. A PID alone never identifies it; the instance key does.</summary>
public sealed class ProcessInstance
{
    internal ProcessInstance(string key, int pid, DateTimeOffset? started, bool uncertain)
    {
        Key = key;
        ProcessId = pid;
        Started = started;
        IdentityUncertain = uncertain;
    }

    /// <summary>Instance key: <c>pid#sequence</c> or <c>pid@start</c> from process telemetry, or <c>pid?n</c> for a
    /// process first seen through other activity, whose start was never observed.</summary>
    public string Key { get; }

    /// <summary>Process id (reused by Windows after exit).</summary>
    public int ProcessId { get; }

    /// <summary>Start time, when the start was observed.</summary>
    public DateTimeOffset? Started { get; }

    /// <summary>Exit time, when the exit was observed.</summary>
    public DateTimeOffset? Exited { get; internal set; }

    /// <summary>True when the start was not observed: the instance is inferred from activity attributed to its PID.</summary>
    public bool IdentityUncertain { get; }

    /// <summary>Parent instance key, only when the parent's start was observed and precedes this start.</summary>
    public string? ParentKey { get; internal set; }

    /// <summary>Parent PID reported by telemetry even when the parent instance is unknown (never used as a link).</summary>
    public int? ReportedParentPid { get; internal set; }

    /// <summary>Image path from telemetry.</summary>
    public string? ImagePath { get; internal set; }

    /// <summary>Command line, when captured.</summary>
    public string? CommandLine { get; internal set; }

    /// <summary>User SID, when captured.</summary>
    public string? UserSid { get; internal set; }

    /// <summary>Event id of the start event, when observed.</summary>
    public Guid? StartEvent { get; internal set; }

    /// <summary>SHA-256 of the image from a valid M5 inspection, when one exists.</summary>
    public string? ImageSha256 { get; internal set; }

    /// <summary>Child instance keys (observed links only).</summary>
    public List<string> Children { get; } = [];

    /// <summary>Recent event ids attributed to this instance (bounded).</summary>
    public Queue<Guid> RecentEvents { get; } = new();

    /// <summary>Remote endpoints this instance connected to or accepted from (bounded, distinct).</summary>
    public List<string> Remotes { get; } = [];

    /// <summary>Files this instance created, wrote, renamed or deleted (bounded, distinct).</summary>
    public List<string> Files { get; } = [];

    /// <summary>Modules loaded (bounded, distinct).</summary>
    public List<string> Modules { get; } = [];

    /// <summary>Whether an alert refers to this instance (pinned: not evicted).</summary>
    public bool Pinned { get; internal set; }

    /// <summary>Image file name in lower case, or empty.</summary>
    public string ImageName => ImagePath is null ? string.Empty : Path.GetFileName(ImagePath).ToLowerInvariant();

    /// <summary>As a persisted record.</summary>
    public ProcessRecord ToRecord() => new(Key, ProcessId, ParentKey, ParentKey is not null, ImagePath,
        CommandLine is { Length: > 4096 } c ? c[..4096] : CommandLine, UserSid, Started, Exited, IdentityUncertain, ImageSha256);
}

/// <summary>
/// The process instance graph. Links are made only from observed starts; a reported parent PID whose instance was not
/// observed stays a number, never a link. Activity events (which carry only a PID) are attributed to the instance that
/// was alive with that PID at the event's source time.
/// </summary>
public sealed class ProcessGraph(int maxInstances = 50_000, int maxRecentEvents = 128)
{
    private const int MaxListItems = 256;
    private static readonly TimeSpan Skew = TimeSpan.FromMilliseconds(50);

    private readonly Dictionary<string, ProcessInstance> _byKey = new(StringComparer.Ordinal);
    private readonly Dictionary<int, List<ProcessInstance>> _byPid = [];
    private readonly LinkedList<string> _exitOrder = new();
    private long _inferred;

    /// <summary>Instances held.</summary>
    public int Count => _byKey.Count;

    /// <summary>Exited instances evicted to stay within the bound.</summary>
    public long Evicted { get; private set; }

    /// <summary>The instance with this key, or null.</summary>
    public ProcessInstance? Get(string key) => _byKey.GetValueOrDefault(key);

    /// <summary>Applies a process start or stop. Returns the instance.</summary>
    public ProcessInstance ApplyProcessEvent(ProcessEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        var pid = e.Process?.ProcessId ?? -1;
        if (e.Action == EventAction.ProcessStart)
        {
            var key = e.Process?.InstanceKey;
            ProcessInstance node;
            if (key is not null && _byKey.TryGetValue(key, out var existing))
            {
                node = existing; // duplicate start from a restarted session: keep the first.
            }
            else
            {
                node = Add(key ?? $"{pid}?{++_inferred}", pid, e.Process?.StartTime ?? e.Timestamp, uncertain: key is null);
            }

            node.ImagePath ??= e.ImagePath;
            node.CommandLine ??= e.CommandLine;
            node.UserSid ??= e.UserSid;
            node.StartEvent ??= e.EventId;
            if (e.Parent is { } parent && node.ParentKey is null)
            {
                node.ReportedParentPid = parent.ProcessId;
                var p = parent.InstanceKey is { } pk && _byKey.TryGetValue(pk, out var exact)
                    ? exact
                    : FindAlive(parent.ProcessId, node.Started ?? e.Timestamp, observedStartOnly: true);
                if (p is not null && p.Key != node.Key && (p.Started is null || p.Started <= (node.Started ?? e.Timestamp) + Skew))
                {
                    node.ParentKey = p.Key;
                    if (p.Children.Count < MaxListItems * 4)
                    {
                        p.Children.Add(node.Key);
                    }
                }
            }

            return node;
        }

        // Stop: find the instance alive at the stop time; an unseen one is recorded as an inferred instance.
        var target = (e.Process?.InstanceKey is { } k ? _byKey.GetValueOrDefault(k) : null) ?? Attribute(pid, e.Timestamp);
        if (target.Exited is null)
        {
            target.Exited = e.Timestamp;
            _exitOrder.AddLast(target.Key);
            Evict();
        }

        return target;
    }

    /// <summary>
    /// The instance that had <paramref name="pid"/> at <paramref name="at"/>. When no observed instance fits, an
    /// inferred one (identity uncertain) is created rather than guessing between reused PIDs.
    /// </summary>
    public ProcessInstance Attribute(int pid, DateTimeOffset at) => FindAlive(pid, at, observedStartOnly: false) ?? Add($"{pid}?{++_inferred}", pid, null, uncertain: true);

    /// <summary>Records an event against an instance and remembers what it touched.</summary>
    public void Note(ProcessInstance node, SensorEvent e)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(e);
        node.RecentEvents.Enqueue(e.EventId);
        while (node.RecentEvents.Count > maxRecentEvents)
        {
            node.RecentEvents.Dequeue();
        }

        switch (e)
        {
            case NetworkEvent n:
                AddDistinct(node.Remotes, n.Remote.ToString());
                break;
            case FileEvent f:
                AddDistinct(node.Files, f.NewPath ?? f.Path);
                break;
            case ImageLoadEvent i:
                AddDistinct(node.Modules, i.Path);
                break;
        }
    }

    /// <summary>Ancestors, nearest first (observed links only, cycle-safe).</summary>
    public List<ProcessInstance> Ancestors(string key, int maxDepth = 32)
    {
        var result = new List<ProcessInstance>();
        var seen = new HashSet<string>(StringComparer.Ordinal) { key };
        var current = Get(key);
        while (current?.ParentKey is { } pk && result.Count < maxDepth && seen.Add(pk) && _byKey.TryGetValue(pk, out var parent))
        {
            result.Add(parent);
            current = parent;
        }

        return result;
    }

    /// <summary>Descendants, breadth first (observed links only, bounded).</summary>
    public List<ProcessInstance> Descendants(string key, int max = 1000)
    {
        var result = new List<ProcessInstance>();
        var seen = new HashSet<string>(StringComparer.Ordinal) { key };
        var queue = new Queue<string>([key]);
        while (queue.Count > 0 && result.Count < max)
        {
            if (!_byKey.TryGetValue(queue.Dequeue(), out var node))
            {
                continue;
            }

            foreach (var c in node.Children)
            {
                if (seen.Add(c) && _byKey.TryGetValue(c, out var child))
                {
                    result.Add(child);
                    queue.Enqueue(c);
                }
            }
        }

        return result;
    }

    /// <summary>Other children of the same observed parent.</summary>
    public List<ProcessInstance> Siblings(string key) =>
        Get(key)?.ParentKey is { } pk && _byKey.TryGetValue(pk, out var parent)
            ? [.. parent.Children.Where(c => c != key).Select(c => _byKey.GetValueOrDefault(c)).OfType<ProcessInstance>()]
            : [];

    /// <summary>Every held instance of an image path, oldest first (execution history).</summary>
    public List<ProcessInstance> History(string imagePath) =>
        [.. _byKey.Values.Where(n => string.Equals(n.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase)).OrderBy(n => n.Started ?? DateTimeOffset.MaxValue)];

    /// <summary>Instances whose image hashed to this SHA-256.</summary>
    public List<ProcessInstance> WithImageHash(string sha256) => [.. _byKey.Values.Where(n => n.ImageSha256 == sha256)];

    /// <summary>Instances whose image path is this path (case-insensitive) and that have not exited.</summary>
    public IEnumerable<ProcessInstance> RunningImage(string path) =>
        _byKey.Values.Where(n => n.Exited is null && string.Equals(n.ImagePath, path, StringComparison.OrdinalIgnoreCase));

    /// <summary>Instances that loaded <paramref name="path"/> and were alive at or after <paramref name="since"/>.</summary>
    public IEnumerable<ProcessInstance> ModuleUsers(string path, DateTimeOffset since) =>
        _byKey.Values.Where(n => (n.Exited is null || n.Exited >= since) && n.Modules.Contains(path, StringComparer.OrdinalIgnoreCase));

    /// <summary>Pins an instance (and its ancestors) so eviction keeps them while an alert refers to them.</summary>
    public void Pin(string key)
    {
        if (Get(key) is { } n)
        {
            n.Pinned = true;
        }

        foreach (var a in Ancestors(key))
        {
            a.Pinned = true;
        }
    }

    private ProcessInstance? FindAlive(int pid, DateTimeOffset at, bool observedStartOnly)
    {
        if (!_byPid.TryGetValue(pid, out var list))
        {
            return null;
        }

        ProcessInstance? best = null;
        foreach (var n in list)
        {
            if (observedStartOnly && n.IdentityUncertain)
            {
                continue;
            }

            var startedBefore = n.Started is null || n.Started <= at + Skew;
            var aliveAt = n.Exited is null || n.Exited >= at - Skew;
            if (startedBefore && aliveAt && (best is null || (n.Started ?? DateTimeOffset.MinValue) > (best.Started ?? DateTimeOffset.MinValue)))
            {
                best = n;
            }
        }

        return best;
    }

    private ProcessInstance Add(string key, int pid, DateTimeOffset? started, bool uncertain)
    {
        var node = new ProcessInstance(key, pid, started, uncertain);
        _byKey[key] = node;
        if (!_byPid.TryGetValue(pid, out var list))
        {
            _byPid[pid] = list = [];
        }

        list.Add(node);
        if (uncertain)
        {
            // Inferred instances never report an exit we can rely on: they are the first to go when over the bound.
            _exitOrder.AddFirst(key);
        }

        if (_byKey.Count > maxInstances)
        {
            Evict();
        }

        return node;
    }

    private void Evict()
    {
        var guard = _exitOrder.Count;
        while (_byKey.Count > maxInstances && _exitOrder.First is { } first && guard-- > 0)
        {
            _exitOrder.RemoveFirst();
            if (!_byKey.TryGetValue(first.Value, out var node))
            {
                continue;
            }

            if (node.Pinned)
            {
                _exitOrder.AddLast(first.Value);
                continue;
            }

            _byKey.Remove(node.Key);
            _byPid[node.ProcessId].Remove(node);
            Evicted++;
        }
    }

    private static void AddDistinct(List<string> list, string value)
    {
        if (list.Count < MaxListItems && !list.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(value);
        }
    }
}