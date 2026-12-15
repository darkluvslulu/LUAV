using LUAV.Windows.Paths;

using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>
/// A real-time trace delivering Kernel-Process records. Abstracted so lifecycle, failure and recovery logic can
/// be tested without administrator rights; the only production implementation is <see cref="EtwKernelProcessTrace"/>.
/// </summary>
internal interface IKernelProcessTrace : IDisposable
{
    /// <summary>Provider-reported lost events (cumulative), if known. Must not throw, including after the session ended.</summary>
    long? EventsLost { get; }

    /// <summary>Creates the session and enables the provider. Throws <see cref="UnauthorizedAccessException"/> without rights.</summary>
    void Start(Action<KernelProcessRecord> onRecord);

    /// <summary>Blocks, delivering records, until stopped or the session ends.</summary>
    void Process();

    /// <summary>Stops the session; <see cref="Process"/> returns.</summary>
    void Stop();
}

/// <summary>ETW implementation over TraceEvent.</summary>
internal sealed class EtwKernelProcessTrace(string sessionName, DevicePathConverter? paths, TimeSpan? flushInterval) : IKernelProcessTrace
{
    private TraceEventSession? _session;
    private Timer? _flush;
    private long? _lastLost;

    /// <summary>
    /// Last successfully read ETW lost-event count. Once the session has stopped, Windows no longer recognises it
    /// (COMException 0x80071069), so the last value read while it was running is returned.
    /// </summary>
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

    public void Start(Action<KernelProcessRecord> onRecord)
    {
        // Default options replace an existing session with the same name: a session orphaned by a crash is
        // reclaimed here instead of leaking (ETW sessions are a limited, system-wide resource).
        var session = new TraceEventSession(sessionName) { StopOnDispose = true };
        try
        {
            session.EnableProvider(KernelProcessNormalizer.ProviderId, TraceEventLevel.Informational, KernelProcessNormalizer.ProcessKeyword);
        }
        catch
        {
            session.Dispose();
            throw;
        }

        session.Source.Dynamic.All += data =>
        {
            if (data.ProviderGuid != KernelProcessNormalizer.ProviderId)
            {
                return;
            }

            var pid = ReadInt(data, "ProcessID") ?? data.ProcessID;
            var image = data.PayloadByName("ImageName") as string;
            if (image is null && (int)data.ID == KernelProcessNormalizer.ProcessStartId && data.Version >= 3)
            {
                image = KernelProcessPayload.StartImageName(data.EventData(), pid);
            }

            onRecord(new KernelProcessRecord(
                (int)data.ID,
                new DateTimeOffset(data.TimeStamp.ToUniversalTime(), TimeSpan.Zero),
                pid,
                ReadULong(data, "ProcessSequenceNumber"),
                ReadTime(data, "CreateTime"),
                ReadInt(data, "ParentProcessID"),
                ReadULong(data, "ParentProcessSequenceNumber"),
                ReadInt(data, "SessionID"),
                Convert(image),
                ReadInt(data, "ExitCode")));
        };
        _session = session;
        if (flushInterval is { } interval && interval > TimeSpan.Zero)
        {
            // ETW real-time sessions otherwise deliver in batches (about once per second when quiet); flushing
            // shortens the delay before LUAV sees an event, so short-lived processes can still be inspected.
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
    }

    private void Flush()
    {
        try
        {
            _session?.Flush();
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // Session ending; the next Process() return is handled by the supervisor.
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private string? Convert(string? path) => path is null || paths is null ? path : paths.Convert(path);

    private static int? ReadInt(TraceEvent data, string name) => data.PayloadByName(name) switch
    {
        int i => i,
        uint u when u <= int.MaxValue => (int)u,
        _ => null,
    };

    private static ulong? ReadULong(TraceEvent data, string name) => data.PayloadByName(name) switch
    {
        ulong u => u,
        long l when l >= 0 => (ulong)l,
        _ => null,
    };

    private static DateTimeOffset? ReadTime(TraceEvent data, string name) => data.PayloadByName(name) switch
    {
        DateTime dt => new DateTimeOffset(dt.ToUniversalTime(), TimeSpan.Zero),
        _ => null,
    };
}