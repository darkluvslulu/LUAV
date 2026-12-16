using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

using Microsoft.Diagnostics.Tracing;
using Microsoft.Win32;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>Raw Microsoft-Windows-Kernel-Registry event fields LUAV uses.</summary>
/// <param name="EventId">Manifest event id.</param>
/// <param name="Timestamp">Event time.</param>
/// <param name="ProcessId">Calling process (event header).</param>
/// <param name="Status">NTSTATUS of the operation (0 = success).</param>
/// <param name="Disposition">CreateKey only: 1 = created new, 2 = opened existing.</param>
/// <param name="ValueName">Value name for value operations.</param>
/// <param name="KeyName">For queued records, the resolved key (rooted kernel path when <paramref name="Complete"/>, else the known relative part).</param>
/// <param name="KeyObject">Kernel key object (handle identity) the event refers to; 0 when not reported.</param>
/// <param name="BaseObject">Create/Open: object the relative name is resolved against; 0 when none.</param>
/// <param name="BaseName">Create/Open: base key name as reported (often empty).</param>
/// <param name="RelativeName">Create/Open: name relative to the base.</param>
/// <param name="Complete">Whether <paramref name="KeyName"/> is rooted.</param>
public readonly record struct KernelRegistryRecord(
    int EventId, DateTimeOffset Timestamp, int ProcessId, uint Status, uint? Disposition, string? KeyName, string? ValueName,
    ulong KeyObject = 0, ulong BaseObject = 0, string? BaseName = null, string? RelativeName = null, bool Complete = true);

/// <summary>Normalises Kernel-Registry records. Pure.</summary>
public sealed class KernelRegistryNormalizer : IEventNormalizer<KernelRegistryRecord>
{
    /// <summary>Microsoft-Windows-Kernel-Registry.</summary>
    public static readonly Guid ProviderId = new("70eb4f03-c1de-4f73-a051-33d13d5413bd");

    /// <summary>CreateKey.</summary>
    public const int CreateKeyId = 1;

    /// <summary>OpenKey (handle tracking only).</summary>
    public const int OpenKeyId = 2;

    /// <summary>CloseKey (handle tracking only).</summary>
    public const int CloseKeyId = 13;

    /// <summary>DeleteKey.</summary>
    public const int DeleteKeyId = 3;

    /// <summary>SetValueKey.</summary>
    public const int SetValueId = 5;

    /// <summary>DeleteValueKey.</summary>
    public const int DeleteValueId = 6;

    /// <summary>CreateKey | SetValueKey | DeleteValueKey | DeleteKey.</summary>
    /// <summary>CreateKey, OpenKey, CloseKey (handle tracking) plus SetValueKey, DeleteValueKey, DeleteKey.</summary>
    public const ulong Keywords = 0x1000 | 0x2000 | 0x1 | 0x100 | 0x200 | 0x4000;

    /// <summary>Events enabled in the session (kernel-side filter).</summary>
    public static readonly IReadOnlyList<int> EventIds = [CreateKeyId, OpenKeyId, DeleteKeyId, SetValueId, DeleteValueId, CloseKeyId];

    /// <inheritdoc/>
    public SensorEvent? Normalize(KernelRegistryRecord raw, EventEnvelope envelope)
    {
        EventAction? action = raw.EventId switch
        {
            CreateKeyId => EventAction.RegistryCreateKey,
            SetValueId => EventAction.RegistrySetValue,
            DeleteKeyId or DeleteValueId => EventAction.RegistryDelete,
            _ => null,
        };

        var key = raw.Complete ? RegistryPaths.Normalize(raw.KeyName) : RegistryPaths.Partial(raw.KeyName);
        if (action is null || raw.ProcessId < 0 || raw.Timestamp == default || key is null)
        {
            return null;
        }

        return new RegistryEvent
        {
            EventId = Guid.CreateVersion7(envelope.ReceivedAt),
            SourceId = envelope.SourceId,
            Sequence = envelope.Sequence,
            Timestamp = raw.Timestamp,
            ReceivedAt = envelope.ReceivedAt,
            Action = action.Value,
            Process = new ProcessIdentity(raw.ProcessId, null),
            KeyPath = key,
            KeyPathComplete = raw.Complete,
            // An empty value name is the key's default value; keep it distinguishable from "no value".
            ValueName = raw.EventId is SetValueId or DeleteValueId ? raw.ValueName ?? string.Empty : null,
        };
    }
}

/// <summary>Kernel registry path to the conventional root-key form.</summary>
public static class RegistryPaths
{
    private static readonly (string Kernel, string Root)[] Roots =
    [
        (@"\REGISTRY\MACHINE", "HKLM"),
        (@"\REGISTRY\USER", "HKU"),
    ];

    /// <summary>
    /// <c>\REGISTRY\MACHINE\X</c> → <c>HKLM\X</c>, <c>\REGISTRY\USER\X</c> → <c>HKU\X</c>; other absolute kernel paths
    /// (e.g. app hives under <c>\REGISTRY\A</c>) are kept as reported. A relative name (no root) is not resolvable and
    /// returns null.
    /// </summary>
    public static string? Normalize(string? kernelPath)
    {
        if (string.IsNullOrWhiteSpace(kernelPath))
        {
            return null;
        }

        var p = kernelPath.TrimEnd('\\');
        foreach (var (kernel, root) in Roots)
        {
            if (p.Equals(kernel, StringComparison.OrdinalIgnoreCase))
            {
                return root;
            }

            if (p.StartsWith(kernel + @"\", StringComparison.OrdinalIgnoreCase))
            {
                return root + p[kernel.Length..];
            }
        }

        return p.StartsWith(@"\REGISTRY\", StringComparison.OrdinalIgnoreCase) ? p : null;
    }

    /// <summary>A relative key name as known (no leading/trailing separators); null when empty or rooted.</summary>
    public static string? Partial(string? relative)
    {
        var p = relative?.Trim('\\');
        return string.IsNullOrWhiteSpace(p) || relative!.StartsWith(@"\REGISTRY\", StringComparison.OrdinalIgnoreCase) ? null : p;
    }

    /// <summary>Joins CreateKey's base and relative names the way the kernel resolves them.</summary>
    public static string? Join(string? baseName, string? relativeName)
    {
        if (string.IsNullOrEmpty(relativeName))
        {
            return string.IsNullOrEmpty(baseName) ? null : baseName;
        }

        if (relativeName.StartsWith('\\') || string.IsNullOrEmpty(baseName))
        {
            return relativeName;
        }

        return baseName.TrimEnd('\\') + "\\" + relativeName;
    }
}

/// <summary>Options for <see cref="EtwRegistryEventSource"/>.</summary>
/// <summary>Options for <see cref="EtwRegistryEventSource"/>.</summary>
public sealed record EtwRegistrySourceOptions : EtwSourceOptions
{
    /// <summary>Upper bound on tracked open key handles (key object → name); the table resets when full (counted).</summary>
    public int MaxTrackedKeys { get; init; } = 65_536;
}

/// <summary>
/// Registry key create, value set and key/value delete from the standard Microsoft-Windows-Kernel-Registry provider.
/// The provider names most changes only by a kernel key object, so the source tracks key handles from OpenKey,
/// CreateKey and CloseKey events (key object → name). A key opened before tracing began, relative to a handle LUAV never
/// saw, is reported with only the part that was named and <see cref="RegistryEvent.KeyPathComplete"/> = false.
/// Failed operations and CreateKey on an existing key are filtered (not changes); changes to keys of which nothing at
/// all is known are filtered too (counted), never guessed.
/// </summary>
public sealed class EtwRegistryEventSource : EtwEventSource<KernelRegistryRecord>
{
    /// <summary>Source id.</summary>
    public const string Id = "etw.kernel-registry";

    /// <summary>ETW session name.</summary>
    public const string SessionName = "LUAV-KernelRegistry";

    private const uint CreatedNewKey = 1;

    private readonly int _maxKeys;

    // Only touched on the single ETW callback thread (Admit) and before a run starts, so no locking.
    private readonly Dictionary<ulong, (string Name, bool Complete)> _keys = [];

    /// <summary>Creates the source.</summary>
    public EtwRegistryEventSource(EtwRegistrySourceOptions? options = null, TimeProvider? time = null)
        : this(options, null, time, () => new EtwProviderTrace<KernelRegistryRecord>(
            (options ?? new EtwRegistrySourceOptions()).SessionName ?? SessionName,
            [new EtwProviderSpec(KernelRegistryNormalizer.ProviderId, KernelRegistryNormalizer.Keywords, KernelRegistryNormalizer.EventIds)],
            (data, _) => Parse(data),
            null,
            (options ?? new EtwRegistrySourceOptions()).FlushInterval))
    {
    }

    internal EtwRegistryEventSource(EtwRegistrySourceOptions? options, Func<bool>? isElevated, TimeProvider? time, Func<IEtwTrace<KernelRegistryRecord>> traceFactory)
        : base(Id, new HashSet<SensorEventKind> { SensorEventKind.Registry }, "Administrator (standard ETW kernel provider)", options ?? new EtwRegistrySourceOptions(), isElevated, time, traceFactory, new KernelRegistryNormalizer())
    {
        _maxKeys = (options ?? new EtwRegistrySourceOptions()).MaxTrackedKeys;
    }

    /// <summary>Times the key-handle table was cleared because it reached its bound.</summary>
    public long KeyTableResets { get; private set; }

    private protected override string SessionDescription => "Kernel-Registry ETW session";

    private protected override void OnRunStarting() => _keys.Clear();

    internal static KernelRegistryRecord? Parse(TraceEvent data)
    {
        var id = (int)data.ID;
        if (!KernelRegistryNormalizer.EventIds.Contains(id))
        {
            return null;
        }

        var createOrOpen = id is KernelRegistryNormalizer.CreateKeyId or KernelRegistryNormalizer.OpenKeyId;
        return new KernelRegistryRecord(
            id,
            Payload.Timestamp(data),
            data.ProcessID,
            Payload.UInt(data, "Status") ?? uint.MaxValue,
            createOrOpen ? Payload.UInt(data, "Disposition") : null,
            createOrOpen ? null : Payload.String(data, "KeyName"),
            Payload.String(data, "ValueName"),
            Payload.ULong(data, "KeyObject") ?? 0,
            createOrOpen ? Payload.ULong(data, "BaseObject") ?? 0 : 0,
            createOrOpen ? Payload.String(data, "BaseName") : null,
            createOrOpen ? Payload.String(data, "RelativeName") : null);
    }

    /// <summary>Resolves a Create/Open name: base from the event, else from a tracked handle, else partial.</summary>
    internal (string Name, bool Complete)? ResolveOpened(in KernelRegistryRecord r)
    {
        var relative = r.RelativeName;
        if (relative is not null && relative.StartsWith(@"\REGISTRY\", StringComparison.OrdinalIgnoreCase))
        {
            return (relative.TrimEnd('\\'), true);
        }

        if (!string.IsNullOrEmpty(r.BaseName))
        {
            var joined = RegistryPaths.Join(r.BaseName, relative)!;
            return joined.StartsWith(@"\REGISTRY\", StringComparison.OrdinalIgnoreCase) ? (joined.TrimEnd('\\'), true) : Partial(joined);
        }

        if (r.BaseObject != 0 && _keys.TryGetValue(r.BaseObject, out var parent))
        {
            return string.IsNullOrEmpty(relative)
                ? parent
                : (parent.Name.TrimEnd('\\') + "\\" + relative.Trim('\\'), parent.Complete);
        }

        return Partial(relative);
    }

    private static (string, bool)? Partial(string? name) => RegistryPaths.Partial(name) is { } p ? (p, false) : null;

    private void Track(ulong keyObject, (string Name, bool Complete) name)
    {
        if (keyObject == 0)
        {
            return;
        }

        if (_keys.Count >= _maxKeys && !_keys.ContainsKey(keyObject))
        {
            _keys.Clear();
            KeyTableResets++;
        }

        _keys[keyObject] = name;
    }

    private protected override RecordDisposition Admit(ref KernelRegistryRecord record)
    {
        switch (record.EventId)
        {
            case KernelRegistryNormalizer.CloseKeyId:
                _keys.Remove(record.KeyObject); // handle gone: its object address may be reused
                return RecordDisposition.Internal;

            case KernelRegistryNormalizer.OpenKeyId:
            case KernelRegistryNormalizer.CreateKeyId:
                if (record.Status != 0)
                {
                    return RecordDisposition.Filtered;
                }

                var opened = ResolveOpened(record);
                if (opened is { } o)
                {
                    Track(record.KeyObject, o);
                }

                if (record.EventId == KernelRegistryNormalizer.OpenKeyId || record.Disposition != CreatedNewKey)
                {
                    return record.EventId == KernelRegistryNormalizer.OpenKeyId ? RecordDisposition.Internal : RecordDisposition.Filtered;
                }

                if (opened is not { } created)
                {
                    return RecordDisposition.Filtered; // a new key with no name at all: nothing honest to report
                }

                record = record with { KeyName = created.Name, Complete = created.Complete };
                return RecordDisposition.Queue;

            default:
                if (record.Status != 0)
                {
                    return RecordDisposition.Filtered; // failed operation: nothing changed
                }

                (string Name, bool Complete)? key =
                    record.KeyName is { } k && k.StartsWith(@"\REGISTRY\", StringComparison.OrdinalIgnoreCase) ? (k.TrimEnd('\\'), true)
                    : _keys.TryGetValue(record.KeyObject, out var known) ? known
                    : Partial(record.KeyName);
                if (key is not { } resolved)
                {
                    return RecordDisposition.Filtered; // key unknown: no guessing
                }

                if (record.EventId == KernelRegistryNormalizer.DeleteKeyId)
                {
                    _keys.Remove(record.KeyObject);
                }

                record = record with { KeyName = resolved.Name, Complete = resolved.Complete };
                return RecordDisposition.Queue;
        }
    }

    private protected override string? SelfTestKey(in KernelRegistryRecord record)
    {
        if (record.EventId != KernelRegistryNormalizer.SetValueId || record.KeyName is not { } k)
        {
            return null;
        }

        var slash = k.LastIndexOf('\\');
        return (slash < 0 ? k : k[(slash + 1)..]).ToUpperInvariant();
    }

    private protected override string DescribeSelfTest(string key) => $"value write to self-test key {key}";

    private protected override Task<string> TriggerSelfTestAsync(CancellationToken ct)
    {
        var name = $"LUAV-SelfTest-{Guid.NewGuid():N}";
        using (var key = Registry.CurrentUser.CreateSubKey(@"Software\" + name, writable: true, RegistryOptions.Volatile))
        {
            key.SetValue("probe", 1, RegistryValueKind.DWord);
        }

        Registry.CurrentUser.DeleteSubKey(@"Software\" + name, throwOnMissingSubKey: false);
        return Task.FromResult(name.ToUpperInvariant());
    }
}