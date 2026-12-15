using System.Runtime.CompilerServices;
using System.Threading.Channels;
using LUAV.Core.Sensors;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers.Paths;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>
/// Process start/stop telemetry from the standard (unrestricted) Microsoft-Windows-Kernel-Process
/// ETW provider. Requires administrator rights; without them it reports
/// <see cref="SensorHealthState.Unavailable"/> and yields no events.
/// </summary>
public sealed class EtwProcessEventSource : IEventSource
{
    /// <summary>Provider identifier.</summary>
    public const string Id = "etw.kernel-process";

    /// <summary>
    /// Fixed ETW session name. Re-using a fixed name means a session orphaned by a crash is replaced on
    /// the next start instead of leaking (ETW sessions are a limited system-wide resource).
    /// </summary>
    public const string SessionName = "LUAV-KernelProcess";

    private const string Requirement = "Administrator (standard ETW kernel provider)";

    private readonly SensorHealthMonitor _health;
    private readonly Func<bool> _isElevated;
    private readonly int _capacity;
    private readonly DevicePathConverter? _paths;
    private readonly TimeProvider _time;
    private readonly KernelProcessNormalizer _normalizer = new();
    private TraceEventSession? _session;
    private long _sequence;

    /// <summary>Creates the source.</summary>
    /// <param name="staleAfter">Silence after which visibility is reported lost. Default 2 minutes.</param>
    /// <param name="capacity">Bounded buffer size between ETW and the consumer.</param>
    /// <param name="isElevated">Elevation check; injectable for tests.</param>
    /// <param name="time">Clock.</param>
    /// <param name="paths">Converts NT device image paths to drive paths; null leaves them unchanged.</param>
    public EtwProcessEventSource(
        TimeSpan? staleAfter = null,
        int capacity = 4096,
        Func<bool>? isElevated = null,
        TimeProvider? time = null,
        DevicePathConverter? paths = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 16);
        _capacity = capacity;
        _paths = paths;
        _time = time ?? TimeProvider.System;
        _isElevated = isElevated ?? (() => TraceEventSession.IsElevated() == true);
        _health = new SensorHealthMonitor(Id, staleAfter ?? TimeSpan.FromMinutes(2), _time);
    }

    /// <inheritdoc />
    public string SourceId => Id;

    /// <inheritdoc />
    public IReadOnlySet<SensorEventKind> Kinds { get; } = new HashSet<SensorEventKind> { SensorEventKind.Process };

    /// <inheritdoc />
    public SensorCapability EvaluateCapability() => _isElevated()
        ? new SensorCapability(CapabilityAvailability.Available, Requirement)
        : new SensorCapability(CapabilityAvailability.Unavailable, Requirement, "Kernel-Process ETW session requires administrator rights.");

    /// <inheritdoc />
    public SensorHealthReport GetHealth()
    {
        if (Volatile.Read(ref _session) is { } s)
        {
            try
            {
                _health.SetProviderLost(s.EventsLost);
            }
            catch (ObjectDisposedException)
            {
                // Session closed between read and query; last known value stands.
            }
        }

        return _health.GetHealth();
    }

    /// <inheritdoc />
    public async IAsyncEnumerable<SensorEvent> ReadEventsAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var capability = EvaluateCapability();
        if (capability.Availability != CapabilityAvailability.Available)
        {
            _health.MarkUnavailable(capability.Reason ?? capability.Requirement);
            yield break;
        }

        var channel = Channel.CreateBounded<SensorEvent>(new BoundedChannelOptions(_capacity)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait, // TryWrite fails when full; drops are counted below.
        });

        TraceEventSession session;
        try
        {
            // Default options replace an existing session of the same name (orphan cleanup).
            session = new TraceEventSession(SessionName) { StopOnDispose = true };
            session.EnableProvider(KernelProcessNormalizer.ProviderId, TraceEventLevel.Informational, KernelProcessNormalizer.ProcessKeyword);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Runtime.InteropServices.COMException or InvalidOperationException)
        {
            _health.MarkFaulted($"Failed to start ETW session: {ex.Message}");
            yield break;
        }

        Volatile.Write(ref _session, session);

        session.Source.Dynamic.All += data =>
        {
            if (data.ProviderGuid != KernelProcessNormalizer.ProviderId)
            {
                return;
            }

            var raw = new KernelProcessRecord(
                (int)data.ID,
                new DateTimeOffset(data.TimeStamp.ToUniversalTime(), TimeSpan.Zero),
                ReadInt(data, "ProcessID") ?? data.ProcessID,
                ReadTime(data, "CreateTime"),
                ReadInt(data, "ParentProcessID"),
                ToDrivePath(data.PayloadByName("ImageName") as string));

            var envelope = new EventEnvelope(Id, _sequence + 1, _time.GetUtcNow());
            if (_normalizer.Normalize(raw, envelope) is not { } evt)
            {
                return;
            }

            _sequence++; // Consumed whether delivered or dropped, so drops appear as sequence gaps.
            if (channel.Writer.TryWrite(evt))
            {
                _health.RecordEvent();
            }
            else
            {
                _health.RecordDropped();
            }
        };

        _health.MarkStarted();

        var pump = Task.Factory.StartNew(
            () =>
            {
                try
                {
                    session.Source.Process();
                    if (!cancellationToken.IsCancellationRequested)
                    {
                        _health.MarkFaulted("ETW session ended unexpectedly.");
                    }
                }
                catch (Exception ex)
                {
                    _health.MarkFaulted($"ETW processing failed: {ex.Message}");
                }
                finally
                {
                    channel.Writer.TryComplete();
                }
            },
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);

        using var stop = cancellationToken.Register(() => session.Stop());
        try
        {
            await foreach (var evt in channel.Reader.ReadAllAsync(CancellationToken.None).ConfigureAwait(false))
            {
                yield return evt;
            }
        }
        finally
        {
            _health.SetProviderLost(session.EventsLost);
            Volatile.Write(ref _session, null);
            session.Dispose();
            await pump.ConfigureAwait(false);
        }
    }

    private string? ToDrivePath(string? path) => path is null || _paths is null ? path : _paths.Convert(path);

    private static int? ReadInt(TraceEvent data, string name) => data.PayloadByName(name) switch
    {
        int i => i,
        uint u when u <= int.MaxValue => (int)u,
        _ => null,
    };

    private static DateTimeOffset? ReadTime(TraceEvent data, string name) => data.PayloadByName(name) switch
    {
        DateTime dt => new DateTimeOffset(dt.ToUniversalTime(), TimeSpan.Zero),
        _ => null,
    };
}
