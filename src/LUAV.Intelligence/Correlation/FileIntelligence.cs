using LUAV.Domain.Inspection;
using LUAV.Domain.Telemetry;

namespace LUAV.Intelligence.Correlation;

/// <summary>What LUAV knows about one path from file telemetry and M5 inspections.</summary>
public sealed class FileState(string path)
{
    /// <summary>The path as first seen.</summary>
    public string Path { get; } = path;

    /// <summary>Last observed creation (or rename onto this path): time, instance key and event id.</summary>
    public (DateTimeOffset At, string Process, Guid Event)? Created { get; internal set; }

    /// <summary>Last observed write.</summary>
    public (DateTimeOffset At, string Process, Guid Event)? Written { get; internal set; }

    /// <summary>Last observed delete or rename away from this path.</summary>
    public DateTimeOffset? Removed { get; internal set; }

    /// <summary>The newest inspection of this path, and the source time at which it started.</summary>
    public (InspectionResult Result, DateTimeOffset StartedAt)? Inspection { get; internal set; }

    /// <summary>
    /// The inspection, only while it still describes the file: it hashed the content, and no create, write, rename or
    /// delete of this path has been observed since it started. Path equality alone is not identity.
    /// </summary>
    public InspectionResult? ValidInspection
    {
        get
        {
            if (Inspection is not { } i || i.Result.File is null)
            {
                return null;
            }

            var changed = (Created?.At > i.StartedAt) || (Written?.At > i.StartedAt) || (Removed > i.StartedAt);
            return changed ? null : i.Result;
        }
    }
}

/// <summary>
/// Joins file telemetry with M5 inspection results by path, invalidating an inspection whenever the path's content
/// may have changed. Bounded: the least recently touched paths are forgotten first.
/// </summary>
public sealed class FileIntelligence(int maxPaths = 100_000)
{
    private readonly Dictionary<string, LinkedListNode<FileState>> _byPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly LinkedList<FileState> _lru = new();

    /// <summary>Paths tracked.</summary>
    public int Count => _byPath.Count;

    /// <summary>The state for a path, or null.</summary>
    public FileState? Get(string path) => _byPath.TryGetValue(path, out var n) ? n.Value : null;

    /// <summary>Applies a file event attributed to <paramref name="process"/>.</summary>
    public void Apply(FileEvent e, string process)
    {
        ArgumentNullException.ThrowIfNull(e);
        switch (e.Action)
        {
            case EventAction.FileCreate:
                Touch(e.Path).Created = (e.Timestamp, process, e.EventId);
                break;
            case EventAction.FileWrite:
                Touch(e.Path).Written = (e.Timestamp, process, e.EventId);
                break;
            case EventAction.FileDelete:
                Touch(e.Path).Removed = e.Timestamp;
                break;
            case EventAction.FileRename:
                Touch(e.Path).Removed = e.Timestamp;
                if (e.NewPath is { } target)
                {
                    // Content arriving under a new name counts as creation at that path.
                    Touch(target).Created = (e.Timestamp, process, e.EventId);
                }

                break;
        }
    }

    /// <summary>Records an inspection of <paramref name="path"/> that started at source time <paramref name="startedAt"/>.</summary>
    public void ApplyInspection(string path, InspectionResult result, DateTimeOffset startedAt) => Touch(path).Inspection = (result, startedAt);

    private FileState Touch(string path)
    {
        if (_byPath.TryGetValue(path, out var node))
        {
            _lru.Remove(node);
            _lru.AddLast(node);
            return node.Value;
        }

        var state = new FileState(path);
        _byPath[path] = _lru.AddLast(state);
        if (_byPath.Count > maxPaths && _lru.First is { } oldest)
        {
            _lru.RemoveFirst();
            _byPath.Remove(oldest.Value.Path);
        }

        return state;
    }
}

/// <summary>
/// Per-process file activity in a sliding window, as evidence for later ransomware analysis (M9). Rates and rename
/// patterns only; entropy is not used here.
/// </summary>
public sealed class FileActivityWindow(TimeSpan window)
{
    private readonly Queue<(DateTimeOffset At, EventAction Action, string Directory, bool ExtensionChanged)> _items = new();

    /// <summary>Writes in the window.</summary>
    public int Writes { get; private set; }

    /// <summary>Renames in the window.</summary>
    public int Renames { get; private set; }

    /// <summary>Renames that changed the file extension.</summary>
    public int ExtensionChanges { get; private set; }

    /// <summary>Deletes in the window.</summary>
    public int Deletes { get; private set; }

    /// <summary>Distinct directories touched in the window.</summary>
    public int Directories => _items.Select(i => i.Directory).Distinct(StringComparer.OrdinalIgnoreCase).Count();

    /// <summary>Adds an event and drops those older than the window. Bounded to 10,000 items.</summary>
    public void Add(FileEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        var ext = e.Action == EventAction.FileRename && e.NewPath is { } np
            && !string.Equals(System.IO.Path.GetExtension(e.Path), System.IO.Path.GetExtension(np), StringComparison.OrdinalIgnoreCase);
        _items.Enqueue((e.Timestamp, e.Action, System.IO.Path.GetDirectoryName(e.Path) ?? string.Empty, ext));
        Count(e.Action, ext, +1);
        while (_items.Count > 0 && (_items.Count > 10_000 || e.Timestamp - _items.Peek().At > window))
        {
            var old = _items.Dequeue();
            Count(old.Action, old.ExtensionChanged, -1);
        }
    }

    private void Count(EventAction action, bool ext, int d)
    {
        switch (action)
        {
            case EventAction.FileWrite:
                Writes += d;
                break;
            case EventAction.FileRename:
                Renames += d;
                ExtensionChanges += ext ? d : 0;
                break;
            case EventAction.FileDelete:
                Deletes += d;
                break;
        }
    }
}