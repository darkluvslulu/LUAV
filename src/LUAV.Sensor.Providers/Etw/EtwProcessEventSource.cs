using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;

using LUAV.Core.Sensors;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Windows.Paths;
using LUAV.Windows.Processes;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>Options for <see cref="EtwProcessEventSource"/>.</summary>
public sealed record EtwProcessSourceOptions
{
    /// <summary>Bounded queue between the ETW callback and processing. Full queue = drop newest, counted.</summary>
    public int QueueCapacity { get; init; } = 8192;

    /// <summary>Read command line and user from the live process after a start event (identity-verified).</summary>
    public bool EnrichFromLiveProcess { get; init; } = true;

    /// <summary>Include the command line in enrichment. Command lines can contain secrets; disable to avoid collecting them.</summary>
    public bool CaptureCommandLine { get; init; } = true;

    /// <summary>Restarts allowed within <see cref="RecoveryWindow"/> before the sensor is reported Failed.</summary>
    public int MaxRecoveryAttempts { get; init; } = 5;

    /// <summary>Window over which recovery attempts are counted.</summary>
    public TimeSpan RecoveryWindow { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>First restart delay; doubles per consecutive failure up to 30 s.</summary>
    public TimeSpan InitialBackoff { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>After start, launch a harmless process and confirm its start event is observed.</summary>
    public bool VisibilitySelfTest { get; init; } = true;

    /// <summary>How long the self-test waits for the canary's start event.</summary>
    public TimeSpan SelfTestTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// How often the ETW session buffers are flushed to LUAV. Shorter = lower delivery latency (more processes
    /// still alive for enrichment) at the cost of periodic flush calls. Null or zero leaves ETW's own batching.
    /// </summary>
    public TimeSpan? FlushInterval { get; init; } = TimeSpan.FromMilliseconds(50);
}

/// <summary>
/// Process start/stop telemetry from the standard, unrestricted Microsoft-Windows-Kernel-Process ETW provider.
/// <list type="bullet">
/// <item>Requires administrator rights; without them the sensor is <see cref="SensorHealthState.Unavailable"/> and yields nothing.</item>
/// <item>The ETW callback only enqueues (non-blocking, bounded, drops counted); normalisation, live-process
/// enrichment and validation run on the consumer side (<see cref="EventPipeline{TRaw}"/>).</item>
/// <item>If the session ends unexpectedly or processing throws, it is restarted with backoff; after
/// <see cref="EtwProcessSourceOptions.MaxRecoveryAttempts"/> failures in the window it is reported Failed.</item>
/// <item>Health is provider-specific: session running, ETW lost-event count, LUAV drops, and a visibility
/// self-test. Silence alone is never failure.</item>
/// </list>
/// </summary>
public sealed class EtwProcessEventSource : IEventSource
{
    /// <summary>Provider identifier.</summary>
    public const string Id = "etw.kernel-process";

    /// <summary>Fixed ETW session name, so a session orphaned by a crash is reclaimed on the next start.</summary>
    public const string SessionName = "LUAV-KernelProcess";

    private const string Requirement = "Administrator (standard ETW kernel provider)";
    private const int RecentStartCapacity = 4096;

    private readonly EtwProcessSourceOptions _options;
    private readonly SensorHealthMonitor _health;
    private readonly Func<bool> _isElevated;
    private readonly TimeProvider _time;
    private readonly Func<IKernelProcessTrace> _traceFactory;
    private readonly Func<int, DateTimeOffset, bool, ProcessInspection> _inspect;
    private readonly Func<CancellationToken, Task<int>> _launchCanary;
    private readonly KernelProcessNormalizer _normalizer = new();
    private readonly Lock _recentGate = new();
    private readonly HashSet<int> _recentStarts = [];
    private readonly Queue<int> _recentOrder = new();
    private IKernelProcessTrace? _trace;
    private long _lostFromEndedSessions;
    private int _running;

    /// <summary>Creates the source.</summary>
    public EtwProcessEventSource(EtwProcessSourceOptions? options = null, TimeProvider? time = null, DevicePathConverter? paths = null)
        : this(options, null, time, () => new EtwKernelProcessTrace(SessionName, paths, (options ?? new EtwProcessSourceOptions()).FlushInterval), null, null)
    {
    }

    /// <summary>Test seam: every external dependency injectable.</summary>
    internal EtwProcessEventSource(
        EtwProcessSourceOptions? options,
        Func<bool>? isElevated,
        TimeProvider? time,
        Func<IKernelProcessTrace> traceFactory,
        Func<int, DateTimeOffset, bool, ProcessInspection>? inspect,
        Func<CancellationToken, Task<int>>? launchCanary)
    {
        _options = options ?? new EtwProcessSourceOptions();
        ArgumentOutOfRangeException.ThrowIfLessThan(_options.QueueCapacity, 16);
        ArgumentOutOfRangeException.ThrowIfNegative(_options.MaxRecoveryAttempts);
        _time = time ?? TimeProvider.System;
        _isElevated = isElevated ?? LUAV.Windows.Security.ProcessPrivileges.IsElevated;
        _traceFactory = traceFactory;
        _inspect = inspect ?? ((pid, start, cmd) => ProcessInspector.Inspect(pid, start, cmd));
        _launchCanary = launchCanary ?? LaunchCanaryAsync;
        _health = new SensorHealthMonitor(Id, _time);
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
        RefreshLost();
        return _health.GetHealth();
    }

    /// <inheritdoc />
    public async IAsyncEnumerable<SensorEvent> ReadEventsAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _running, 1) == 1)
        {
            throw new InvalidOperationException("The source is already being read.");
        }

        try
        {
            var capability = EvaluateCapability();
            if (capability.Availability != CapabilityAvailability.Available)
            {
                _health.MarkUnavailable(capability.Reason ?? capability.Requirement);
                yield break;
            }

            _health.MarkStarting();
            var pipeline = new EventPipeline<KernelProcessRecord>(Id, _normalizer, _health, _options.QueueCapacity, Enrich, _time);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var supervisor = Task.Factory.StartNew(() => Supervise(pipeline, stop.Token), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            using var registration = stop.Token.Register(() => Volatile.Read(ref _trace)?.Stop());
            try
            {
                await foreach (var e in pipeline.ReadAllAsync(CancellationToken.None).ConfigureAwait(false))
                {
                    yield return e;
                }
            }
            finally
            {
                // Consumer finished, broke out, or was cancelled: stop the session and wait for the supervisor.
                await stop.CancelAsync().ConfigureAwait(false);
                Volatile.Read(ref _trace)?.Stop();
                await supervisor.ConfigureAwait(false);
                RefreshLost();
                _health.MarkStopped(); // no effect if already Failed or Unavailable
            }
        }
        finally
        {
            Volatile.Write(ref _running, 0);
        }
    }

    private void Supervise(EventPipeline<KernelProcessRecord> pipeline, CancellationToken ct)
    {
        var failures = new Queue<DateTimeOffset>();
        var backoff = _options.InitialBackoff;
        var selfTestStarted = false;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var trace = _traceFactory();
                string? failure = null;
                try
                {
                    trace.Start(record =>
                    {
                        if (record.EventId == KernelProcessNormalizer.ProcessStartId)
                        {
                            NoteStart(record.ProcessId);
                        }

                        pipeline.Offer(record);
                    });
                }
                catch (UnauthorizedAccessException ex)
                {
                    trace.Dispose();
                    _health.MarkUnavailable($"Access denied creating the Kernel-Process ETW session: {ex.Message}");
                    return;
                }
#pragma warning disable CA1031 // Any start failure must be reported as sensor health, not crash the service.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    trace.Dispose();
                    failure = $"Failed to start ETW session: {ex.GetType().Name}: {ex.Message}";
                }

                if (failure is null)
                {
                    Volatile.Write(ref _trace, trace);
                    if (ct.IsCancellationRequested)
                    {
                        trace.Stop();
                    }

                    _health.MarkRunning();
                    if (_options.VisibilitySelfTest && !selfTestStarted)
                    {
                        selfTestStarted = true;
                        _ = SelfTestAsync(ct);
                    }

                    try
                    {
                        trace.Process();
                        if (!ct.IsCancellationRequested)
                        {
                            failure = "ETW session ended unexpectedly (stopped externally or by the system).";
                        }
                    }
#pragma warning disable CA1031 // A processing failure becomes a recovery attempt and is visible in health.
                    catch (Exception ex)
#pragma warning restore CA1031
                    {
                        failure = $"ETW processing failed: {ex.GetType().Name}: {ex.Message}";
                    }
                    finally
                    {
                        Interlocked.Add(ref _lostFromEndedSessions, trace.EventsLost ?? 0);
                        Volatile.Write(ref _trace, null);
                        trace.Dispose();
                    }
                }

                if (failure is null)
                {
                    return; // clean stop
                }

                var now = _time.GetUtcNow();
                failures.Enqueue(now);
                while (failures.Count > 0 && now - failures.Peek() > _options.RecoveryWindow)
                {
                    failures.Dequeue();
                }

                if (failures.Count > _options.MaxRecoveryAttempts)
                {
                    _health.MarkFailed($"{failure} Gave up after {_options.MaxRecoveryAttempts} recovery attempt(s) within {_options.RecoveryWindow.TotalMinutes:F0} min.");
                    return;
                }

                _health.MarkRecovering(failure);
                if (ct.WaitHandle.WaitOne(backoff))
                {
                    return;
                }

                backoff = TimeSpan.FromTicks(Math.Min(backoff.Ticks * 2, TimeSpan.FromSeconds(30).Ticks));
            }
        }
        finally
        {
            pipeline.Complete();
        }
    }

    private SensorEvent Enrich(SensorEvent e)
    {
        if (!_options.EnrichFromLiveProcess || e is not ProcessEvent { Action: EventAction.ProcessStart, Process: { StartTime: { } start } subject } pe)
        {
            return e;
        }

        var result = _inspect(subject.ProcessId, start, _options.CaptureCommandLine);
        // The image path from the verified live process fills in only when the event itself had none.
        return pe with { CommandLine = result.CommandLine, UserSid = result.UserSid, Enrichment = result.Status, ImagePath = pe.ImagePath ?? result.ImagePath };
    }

    private async Task SelfTestAsync(CancellationToken ct)
    {
        try
        {
            var pid = await _launchCanary(ct).ConfigureAwait(false);
            var deadline = _time.GetUtcNow() + _options.SelfTestTimeout;
            while (_time.GetUtcNow() < deadline)
            {
                if (SawStart(pid))
                {
                    _health.MarkVisibilityVerified();
                    return;
                }

                await Task.Delay(100, ct).ConfigureAwait(false);
            }

            _health.MarkVisibilityUnverified($"visibility self-test failed: start of canary process {pid} was not observed within {_options.SelfTestTimeout.TotalSeconds:F0}s");
        }
        catch (OperationCanceledException)
        {
            // Stopping; no verdict.
        }
        catch (Win32Exception ex)
        {
            _health.MarkVisibilityUnverified($"visibility self-test could not start its canary process: {ex.Message}");
        }
        catch (InvalidOperationException ex)
        {
            _health.MarkVisibilityUnverified($"visibility self-test could not start its canary process: {ex.Message}");
        }
    }

    /// <summary>Starts a harmless, short-lived process (<c>cmd.exe /d /c exit 0</c>) and returns its PID.</summary>
    internal static async Task<int> LaunchCanaryAsync(CancellationToken ct)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("/d");
        psi.ArgumentList.Add("/c");
        psi.ArgumentList.Add("exit 0");
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Canary process did not start.");
        var pid = p.Id;
        await p.WaitForExitAsync(ct).ConfigureAwait(false);
        return pid;
    }

    private void NoteStart(int pid)
    {
        lock (_recentGate)
        {
            if (_recentStarts.Add(pid))
            {
                _recentOrder.Enqueue(pid);
                if (_recentOrder.Count > RecentStartCapacity)
                {
                    _recentStarts.Remove(_recentOrder.Dequeue());
                }
            }
        }
    }

    private bool SawStart(int pid)
    {
        lock (_recentGate)
        {
            return _recentStarts.Contains(pid);
        }
    }

    private void RefreshLost()
    {
        var current = Volatile.Read(ref _trace)?.EventsLost ?? 0;
        var total = Interlocked.Read(ref _lostFromEndedSessions) + current;
        if (total > 0 || Volatile.Read(ref _trace) is not null)
        {
            _health.SetProviderLost(total);
        }
    }
}