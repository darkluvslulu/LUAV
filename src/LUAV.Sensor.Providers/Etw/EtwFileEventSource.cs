using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Windows.Paths;

using Microsoft.Diagnostics.Tracing;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>Raw Microsoft-Windows-Kernel-File event fields LUAV uses.</summary>
/// <param name="EventId">Manifest event id.</param>
/// <param name="Timestamp">Event time.</param>
/// <param name="ProcessId">Issuing process (event header). Cache-manager writes are attributed to System (4).</param>
/// <param name="FileKey">Kernel file key (links name events to I/O events).</param>
/// <param name="Path">File path (drive-letter form when convertible); for writes, resolved from the name table.</param>
/// <param name="NewPath">Rename only: the new path (the event reports it as FilePath); Path is the earlier name.</param>
public readonly record struct KernelFileRecord(int EventId, DateTimeOffset Timestamp, int ProcessId, ulong FileKey, string? Path, string? NewPath = null);

/// <summary>Normalises Kernel-File records. Pure.</summary>
public sealed class KernelFileNormalizer : IEventNormalizer<KernelFileRecord>
{
    /// <summary>Microsoft-Windows-Kernel-File.</summary>
    public static readonly Guid ProviderId = new("edd08927-9cc4-4e65-b970-c2560fb5c289");

    /// <summary>NameCreate: file key gets a name (bookkeeping).</summary>
    public const int NameCreateId = 10;

    /// <summary>NameDelete: file key released (bookkeeping).</summary>
    public const int NameDeleteId = 11;

    /// <summary>Write I/O.</summary>
    public const int WriteId = 16;

    /// <summary>File deleted by path.</summary>
    public const int DeletePathId = 26;

    /// <summary>File renamed; FilePath is the new path (verified live), the old one comes from the name table.</summary>
    public const int RenamePathId = 27;

    /// <summary>A new file was created.</summary>
    public const int CreateNewFileId = 30;

    /// <summary>FILENAME | WRITE | DELETE_PATH | RENAME_SETLINK_PATH | CREATE_NEW_FILE.</summary>
    public const ulong Keywords = 0x10 | 0x200 | 0x400 | 0x800 | 0x1000;

    /// <summary>Events enabled in the session (kernel-side filter).</summary>
    public static readonly IReadOnlyList<int> EventIds = [NameCreateId, NameDeleteId, WriteId, DeletePathId, RenamePathId, CreateNewFileId];

    /// <inheritdoc/>
    public SensorEvent? Normalize(KernelFileRecord raw, EventEnvelope envelope)
    {
        EventAction? action = raw.EventId switch
        {
            CreateNewFileId => EventAction.FileCreate,
            WriteId => EventAction.FileWrite,
            DeletePathId => EventAction.FileDelete,
            RenamePathId => EventAction.FileRename,
            _ => null,
        };

        if (action is null || raw.ProcessId < 0 || raw.Timestamp == default || string.IsNullOrWhiteSpace(raw.Path))
        {
            return null;
        }

        return new FileEvent
        {
            EventId = Guid.CreateVersion7(envelope.ReceivedAt),
            SourceId = envelope.SourceId,
            Sequence = envelope.Sequence,
            Timestamp = raw.Timestamp,
            ReceivedAt = envelope.ReceivedAt,
            Action = action.Value,
            // Kernel-File carries the PID only; start time is unknown here (correlate via lineage).
            Process = new ProcessIdentity(raw.ProcessId, null),
            Path = raw.Path,
            NewPath = action == EventAction.FileRename ? raw.NewPath : null,
        };
    }
}

/// <summary>Options for <see cref="EtwFileEventSource"/>.</summary>
public sealed record EtwFileSourceOptions : EtwSourceOptions
{
    /// <summary>At most one FileWrite per (process, file) in this window. Zero = every write I/O.</summary>
    public TimeSpan WriteCoalesceWindow { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>Upper bound of the file-key → name table (memory bound).</summary>
    public int MaxTrackedNames { get; init; } = 200_000;

    /// <summary>Upper bound of the write-coalescing table.</summary>
    public int MaxTrackedWriters { get; init; } = 32_768;

    /// <summary>Directory for the self-test file (default: the process temp directory).</summary>
    public string? SelfTestDirectory { get; init; }
}

/// <summary>
/// File create, write, rename and delete from the standard Microsoft-Windows-Kernel-File ETW provider.
/// Reads are not collected (volume; no current consumer).
/// </summary>
public sealed class EtwFileEventSource : EtwEventSource<KernelFileRecord>
{
    /// <summary>Source id.</summary>
    public const string Id = "etw.kernel-file";

    /// <summary>ETW session name.</summary>
    public const string SessionName = "LUAV-KernelFile";

    private readonly EtwFileSourceOptions _options;
    private readonly Dictionary<ulong, string> _names = [];
    private readonly Dictionary<(int Pid, ulong Key), long> _lastWrite = [];

    /// <summary>Creates the source.</summary>
    public EtwFileEventSource(EtwFileSourceOptions? options = null, TimeProvider? time = null, DevicePathConverter? paths = null)
        : this(options, null, time, () => new EtwProviderTrace<KernelFileRecord>(
            (options ?? new EtwFileSourceOptions()).SessionName ?? SessionName,
            [new EtwProviderSpec(KernelFileNormalizer.ProviderId, KernelFileNormalizer.Keywords, KernelFileNormalizer.EventIds)],
            Parse,
            paths,
            (options ?? new EtwFileSourceOptions()).FlushInterval))
    {
    }

    internal EtwFileEventSource(EtwFileSourceOptions? options, Func<bool>? isElevated, TimeProvider? time, Func<IEtwTrace<KernelFileRecord>> traceFactory)
        : base(Id, new HashSet<SensorEventKind> { SensorEventKind.File }, "Administrator (standard ETW kernel provider)", options ?? new EtwFileSourceOptions(), isElevated, time, traceFactory, new KernelFileNormalizer())
    {
        _options = options ?? new EtwFileSourceOptions();
        ArgumentOutOfRangeException.ThrowIfLessThan(_options.MaxTrackedNames, 16);
        ArgumentOutOfRangeException.ThrowIfLessThan(_options.MaxTrackedWriters, 16);
    }

    /// <summary>Times the name table reached its bound and was reset (writes to earlier names then cannot be resolved).</summary>
    public long NameTableResets { get; private set; }

    private protected override string SessionDescription => "Kernel-File ETW session";

    internal static KernelFileRecord? Parse(TraceEvent data, DevicePathConverter? paths)
    {
        var id = (int)data.ID;
        var path = id switch
        {
            KernelFileNormalizer.NameCreateId or KernelFileNormalizer.CreateNewFileId => Payload.String(data, "FileName"),
            KernelFileNormalizer.DeletePathId or KernelFileNormalizer.RenamePathId => Payload.String(data, "FilePath"),
            _ => null,
        };

        if (id is not (KernelFileNormalizer.NameCreateId or KernelFileNormalizer.NameDeleteId or KernelFileNormalizer.WriteId
            or KernelFileNormalizer.DeletePathId or KernelFileNormalizer.RenamePathId or KernelFileNormalizer.CreateNewFileId))
        {
            return null;
        }

        return new KernelFileRecord(id, Payload.Timestamp(data), data.ProcessID, Payload.ULong(data, "FileKey") ?? 0, Payload.Path(path, paths));
    }

    private protected override void OnRunStarting()
    {
        _names.Clear();
        _lastWrite.Clear();
    }

    private protected override RecordDisposition Admit(ref KernelFileRecord record)
    {
        switch (record.EventId)
        {
            case KernelFileNormalizer.NameCreateId:
                if (record.FileKey != 0 && record.Path is { } name)
                {
                    if (_names.Count >= _options.MaxTrackedNames && !_names.ContainsKey(record.FileKey))
                    {
                        _names.Clear(); // bounded memory; later writes to older files become unresolvable (counted)
                        NameTableResets++;
                    }

                    _names[record.FileKey] = name;
                }

                return RecordDisposition.Internal;
            case KernelFileNormalizer.NameDeleteId:
                _names.Remove(record.FileKey);
                return RecordDisposition.Internal;
            case KernelFileNormalizer.WriteId:
                if (!_names.TryGetValue(record.FileKey, out var path))
                {
                    return RecordDisposition.Filtered; // name not seen since the session started: no guessing
                }

                if (_options.WriteCoalesceWindow > TimeSpan.Zero)
                {
                    var now = record.Timestamp.UtcTicks;
                    var key = (record.ProcessId, record.FileKey);
                    if (_lastWrite.TryGetValue(key, out var last) && now - last < _options.WriteCoalesceWindow.Ticks)
                    {
                        return RecordDisposition.Filtered;
                    }

                    if (_lastWrite.Count >= _options.MaxTrackedWriters)
                    {
                        _lastWrite.Clear();
                    }

                    _lastWrite[key] = now;
                }

                record = record with { Path = path };
                return RecordDisposition.Queue;
            case KernelFileNormalizer.RenamePathId:
                if (record.Path is not { } target || !_names.TryGetValue(record.FileKey, out var previous))
                {
                    return RecordDisposition.Filtered; // earlier name unknown: no guessing
                }

                _names[record.FileKey] = target;
                record = record with { Path = previous, NewPath = target };
                return RecordDisposition.Queue;
            default:
                return RecordDisposition.Queue;
        }
    }

    private protected override string? SelfTestKey(in KernelFileRecord record) =>
        record.EventId == KernelFileNormalizer.CreateNewFileId && record.Path is { } p ? Path.GetFileName(p).ToUpperInvariant() : null;

    private protected override string DescribeSelfTest(string key) => $"creation of self-test file {key}";

    private protected override async Task<string> TriggerSelfTestAsync(CancellationToken ct)
    {
        var dir = _options.SelfTestDirectory ?? Path.GetTempPath();
        var name = $"luav-selftest-{Guid.NewGuid():N}.tmp";
        var path = Path.Combine(dir, name);
        await File.WriteAllBytesAsync(path, [0x4C, 0x55, 0x41, 0x56], ct).ConfigureAwait(false);
        File.Delete(path);
        return name.ToUpperInvariant();
    }
}