using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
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
[SupportedOSPlatform("windows")]
public sealed class EtwProcessEventSource : IEventSource, ISensorHealth
{
    /// <summary>Provider identifier.</summary>
    public const string Id = "etw.kernel-process";

    private readonly SensorHealthMonitor _health;
    private readonly Func<bool> _isElevated;
    private readonly int _capacity;
    private readonly DevicePathConverter? _paths;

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
        _isElevated = isElevated ?? (() => TraceEventSession.IsElevated() == true);
        _health = new SensorHealthMonitor(Id, staleAfter ?? TimeSpan.FromMinutes(2), time);
    }

    /// <inheritdoc />
    public string SourceId => Id;

    /// <inheritdoc />
    public IReadOnlySet<SensorEventKind> Kinds { get; } = new HashSet<SensorEventKind> { SensorEventKind.Process };

    /// <inheritdoc />
    public SensorHealthReport GetHealth() => _health.GetHealth();

    /// <inheritdoc />
    public async IAsyncEnumerable<SensorEvent> ReadEventsAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        if (!_isElevated())
        {
            _health.MarkUnavailable("Kernel-Process ETW session requires administrator rights.");
            yield break;
        }

        var channel = Channel.CreateBounded<SensorEvent>(new BoundedChannelOptions(_capacity)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait, // TryWrite fails when full; drops are counted below.
        });

        var sessionName = $"LUAV-KernelProcess-{Environment.ProcessId}";
        TraceEventSession session;
        try
        {
            session = new TraceEventSession(sessionName) { StopOnDispose = true };
            session.EnableProvider(KernelProcessNormalizer.ProviderId, TraceEventLevel.Informational, KernelProcessNormalizer.ProcessKeyword);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Runtime.InteropServices.COMException or InvalidOperationException)
        {
            _health.MarkFaulted($"Failed to start ETW session: {ex.Message}");
            yield break;
        }

        session.Source.Dynamic.All += data =>
        {
            if (data.ProviderGuid != KernelProcessNormalizer.ProviderId)
            {
                return;
            }

            var evt = KernelProcessNormalizer.Normalize(
                Id,
                (int)data.ID,
                new DateTimeOffset(data.TimeStamp.ToUniversalTime(), TimeSpan.Zero),
                ReadInt(data, "ProcessID") ?? data.ProcessID,
                ReadInt(data, "ParentProcessID"),
                ToDrivePath(data.PayloadByName("ImageName") as string));

            if (evt is null)
            {
                return;
            }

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
}
