using LUAV.Windows.Paths;

using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>A provider to enable in a session: manifest provider id, keyword mask and, optionally, event ids.</summary>
/// <param name="ProviderId">Manifest provider GUID.</param>
/// <param name="Keywords">MatchAnyKeyword mask.</param>
/// <param name="EventIds">When non-empty, only these event ids are delivered (kernel-side event-id filter).</param>
internal sealed record EtwProviderSpec(Guid ProviderId, ulong Keywords, IReadOnlyList<int>? EventIds = null);

/// <summary>
/// Real-time ETW session for manifest providers, delivering records produced by <c>parse</c>. Records the
/// parser rejects (wrong provider, unusable payload) are skipped before they reach the queue.
/// </summary>
internal class EtwProviderTrace<TRecord>(
    string sessionName,
    IReadOnlyList<EtwProviderSpec> providers,
    Func<TraceEvent, DevicePathConverter?, TRecord?> parse,
    DevicePathConverter? paths,
    TimeSpan? flushInterval) : IEtwTrace<TRecord>
    where TRecord : struct
{
    private readonly HashSet<Guid> _providerIds = [.. providers.Select(p => p.ProviderId)];
    private TraceEventSession? _session;
    private Timer? _flush;
    private long? _lastLost;

    /// <summary>Raw events the parser could not use (unknown id or unusable payload).</summary>
    public long Unparsed { get; private set; }

    public long? EventsLost
    {
        get
        {
            try
            {
                if (_session is { } s)
                {
                    _lastLost = s.EventsLost;
                }
            }
            catch (System.Runtime.InteropServices.COMException)
            {
            }
            catch (ObjectDisposedException)
            {
            }

            return _lastLost;
        }
    }

    public void Start(Action<TRecord> onRecord)
    {
        // Default options replace an existing session with the same name: a session orphaned by a crash is
        // reclaimed here instead of leaking (ETW sessions are a limited, system-wide resource).
        var session = new TraceEventSession(sessionName) { StopOnDispose = true };
        try
        {
            foreach (var p in providers)
            {
                var options = p.EventIds is { Count: > 0 } ids ? new TraceEventProviderOptions { EventIDsToEnable = [.. ids] } : null;
                session.EnableProvider(p.ProviderId, TraceEventLevel.Informational, p.Keywords, options);
            }
        }
        catch
        {
            session.Dispose();
            throw;
        }

        session.Source.Dynamic.All += data =>
        {
            if (!_providerIds.Contains(data.ProviderGuid))
            {
                return;
            }

            TRecord? record;
            try
            {
                record = parse(data, paths);
            }
            catch (InvalidCastException)
            {
                record = null; // payload type differs from the manifest: unusable, not fatal
            }
            catch (ArgumentException)
            {
                record = null;
            }

            if (record is { } r)
            {
                onRecord(r);
            }
            else
            {
                Unparsed++;
            }
        };
        _session = session;
        if (flushInterval is { } interval && interval > TimeSpan.Zero)
        {
            // Real-time sessions otherwise deliver in batches (about once per second when quiet); flushing
            // shortens the delay before LUAV sees an event.
            _flush = new Timer(_ => Flush(), null, interval, interval);
        }
    }

    public void Process() => (_session ?? throw new InvalidOperationException("Not started.")).Source.Process();

    public void Stop()
    {
        _ = EventsLost; // capture the final count while the session still exists
        _flush?.Dispose();
        _flush = null;
        _session?.Stop();
    }

    public void Dispose()
    {
        _flush?.Dispose();
        _flush = null;
        _session?.Dispose();
        _session = null;
        GC.SuppressFinalize(this);
    }

    private void Flush()
    {
        try
        {
            _session?.Flush();
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // Session ending; the supervisor handles the end of Process().
        }
        catch (ObjectDisposedException)
        {
        }
    }
}

/// <summary>Typed payload readers tolerant of the integer widths TraceEvent reports for manifest types.</summary>
internal static class Payload
{
    public static int? Int(TraceEvent data, string name) => data.PayloadByName(name) switch
    {
        int i => i,
        uint u when u <= int.MaxValue => (int)u,
        long l when l is >= 0 and <= int.MaxValue => (int)l,
        ulong u when u <= int.MaxValue => (int)u,
        _ => null,
    };

    public static uint? UInt(TraceEvent data, string name) => data.PayloadByName(name) switch
    {
        int i => unchecked((uint)i),
        uint u => u,
        long l when l is >= 0 and <= uint.MaxValue => (uint)l,
        ulong u when u <= uint.MaxValue => (uint)u,
        _ => null,
    };

    public static ushort? UShort(TraceEvent data, string name) => data.PayloadByName(name) switch
    {
        ushort u => u,
        short s => unchecked((ushort)s),
        int i when i is >= 0 and <= ushort.MaxValue => (ushort)i,
        _ => null,
    };

    public static ulong? ULong(TraceEvent data, string name) => data.PayloadByName(name) switch
    {
        ulong u => u,
        long l => unchecked((ulong)l),
        uint u => u,
        int i => unchecked((uint)i),
        _ => null,
    };

    public static DateTimeOffset? Time(TraceEvent data, string name) => data.PayloadByName(name) switch
    {
        DateTime dt => new DateTimeOffset(dt.ToUniversalTime(), TimeSpan.Zero),
        _ => null,
    };

    public static string? String(TraceEvent data, string name) => data.PayloadByName(name) as string;

    public static byte[]? Bytes(TraceEvent data, string name) => data.PayloadByName(name) as byte[];

    public static DateTimeOffset Timestamp(TraceEvent data) => new(data.TimeStamp.ToUniversalTime(), TimeSpan.Zero);

    public static string? Path(string? path, DevicePathConverter? paths) =>
        string.IsNullOrEmpty(path) || paths is null ? path : paths.Convert(path);
}