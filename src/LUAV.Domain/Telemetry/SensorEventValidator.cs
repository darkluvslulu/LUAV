using LUAV.Domain.Results;

namespace LUAV.Domain.Telemetry;

/// <summary>
/// Pipeline stage 3 (validation): rejects malformed events rather than repairing them.
/// Pure; the caller supplies the current time.
/// </summary>
public static class SensorEventValidator
{
    /// <summary>Maximum tolerated clock skew of <see cref="SensorEvent.Timestamp"/> into the future.</summary>
    public static readonly TimeSpan MaxFutureSkew = TimeSpan.FromMinutes(5);

    /// <summary>Maximum path length accepted in events.</summary>
    public const int MaxPathLength = 32_767;

    private static readonly string[] RegistryRoots = ["HKLM", "HKU", "HKCU", "HKCR", "HKCC", @"\REGISTRY\"];

    /// <summary>True when a registry path starts at a hive root (<c>HKLM</c>, <c>HKU</c>, ... or <c>\REGISTRY\</c>).</summary>
    public static bool IsRootedRegistryPath(string path) =>
        RegistryRoots.Any(r => path.StartsWith(r, StringComparison.OrdinalIgnoreCase) && (r.EndsWith('\\') || path.Length == r.Length || path[r.Length] == '\\'));

    /// <summary>Validates <paramref name="e"/>.</summary>
    public static Result Validate(SensorEvent e, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(e);

        if (e.EventId == Guid.Empty)
        {
            return Error.Validation("event.id.empty", "EventId is required.");
        }

        if (string.IsNullOrWhiteSpace(e.SourceId))
        {
            return Error.Validation("event.source.empty", "SourceId is required.");
        }

        if (e.Sequence < 1)
        {
            return Error.Validation("event.sequence.invalid", "Sequence must start at 1.");
        }

        if (!Enum.IsDefined(e.Action))
        {
            return Error.Validation("event.action.unknown", "Action is not in the closed vocabulary.");
        }

        var expectedKind = EventActions.KindOf(e.Action);
        var actualKind = e switch
        {
            ProcessEvent => SensorEventKind.Process,
            FileEvent => SensorEventKind.File,
            RegistryEvent => SensorEventKind.Registry,
            NetworkEvent => SensorEventKind.Network,
            ImageLoadEvent => SensorEventKind.Image,
            _ => (SensorEventKind?)null,
        };

        if (actualKind != expectedKind)
        {
            return Error.Validation("event.kind.mismatch", $"Action {e.Action} does not belong to {e.GetType().Name}.");
        }

        if (e.Timestamp > now + MaxFutureSkew)
        {
            return Error.Validation("event.timestamp.future", "Timestamp is too far in the future.");
        }

        if (e.Process is { ProcessId: < 0 })
        {
            return Error.Validation("event.process.invalid", "Process id cannot be negative.");
        }

        return e switch
        {
            ProcessEvent { Process: null } => Error.Validation("event.process.missing", "Process events require the subject process."),
            ProcessEvent { ImagePath.Length: > MaxPathLength } => Error.Validation("event.path.too_long", "Image path too long."),
            FileEvent f when string.IsNullOrWhiteSpace(f.Path) || f.Path.Length > MaxPathLength => Error.Validation("event.path.invalid", "File path is empty or too long."),
            FileEvent { Action: EventAction.FileRename, NewPath: null } => Error.Validation("event.rename.no_target", "Rename requires NewPath."),
            RegistryEvent r when string.IsNullOrWhiteSpace(r.KeyPath) => Error.Validation("event.registry.key_empty", "Registry key path is required."),
            RegistryEvent r when r.KeyPath.Length > MaxPathLength || r.ValueName?.Length > MaxPathLength => Error.Validation("event.registry.too_long", "Registry key or value name too long."),
            RegistryEvent { KeyPathComplete: true } r when !IsRootedRegistryPath(r.KeyPath) => Error.Validation("event.registry.not_rooted", "A complete registry key path must start at a hive root."),
            RegistryEvent { KeyPathComplete: false } r when IsRootedRegistryPath(r.KeyPath) => Error.Validation("event.registry.partial_rooted", "A partial registry key path must not claim a hive root."),
            NetworkEvent { Process: null } => Error.Validation("event.process.missing", "Network events require the owning process."),
            ImageLoadEvent i when string.IsNullOrWhiteSpace(i.Path) || i.Path.Length > MaxPathLength => Error.Validation("event.path.invalid", "Image path is empty or too long."),
            ImageLoadEvent { Process: null } => Error.Validation("event.process.missing", "Image loads require the loading process."),
            _ => Result.Success(),
        };
    }
}