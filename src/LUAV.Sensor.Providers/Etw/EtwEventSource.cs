using System.Runtime.CompilerServices;

using LUAV.Core.Sensors;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>Options shared by every ETW-backed sensor.</summary>
public record EtwSourceOptions
{
    /// <summary>Bounded queue between the ETW callback and the consumer. Full queue = counted drop, never blocking.</summary>
    public int QueueCapacity { get; init; } = 8192;

    /// <summary>Session restarts allowed within <see cref="RecoveryWindow"/> before the sensor is Failed.</summary>
    public int MaxRecoveryAttempts { get; init; } = 5;

    /// <summary>Window in which recovery attempts are counted.</summary>
    public TimeSpan RecoveryWindow { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>First delay before restarting a failed session; doubles up to 30 s.</summary>
    public TimeSpan InitialBackoff { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>After start, cause one harmless event of this sensor's kind and confirm it is observed.</summary>
    public bool VisibilitySelfTest { get; init; } = true;

    /// <summary>How long the self-test waits for its event.</summary>
    public TimeSpan SelfTestTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// ETW session name override. Session names are machine-wide and starting a session takes over an existing one with
    /// the same name, so a second LUAV host (probe, tests) must use its own names or it would stop the service's sessions.
    /// </summary>
    public string? SessionName { get; init; }

    /// <summary>Flush interval for the real-time session (shorter delivery delay); null = ETW default batching.</summary>
    public TimeSpan? FlushInterval { get; init; } = TimeSpan.FromMilliseconds(50);
}

/// <summary>One ETW real-time session delivering parsed records. Test doubles implement this.</summary>
internal interface IEtwTrace<TRecord> : IDisposable
{
    /// <summary>Events the session reported as lost (buffers full), when the API exposes it.</summary>
    long? EventsLost { get; }

    /// <summary>Creates the session and enables providers. Throws on failure (access denied, provider error).</summary>
    void Start(Action<TRecord> onRecord);

    /// <summary>Blocks delivering events until the session ends (stopped or failed).</summary>
    void Process();

    /// <summary>Stops the session; <see cref="Process"/> returns.</summary>
    void Stop();
}

/// <summary>
/// Shared supervision for ETW sensors: capability check, session start, bounded pipeline, recovery with back-off,
/// provider loss accounting, a visibility self-test and clean stop. Derived sources supply the trace, the
/// normaliser and the self-test.
/// </summary>
public abstract class EtwEventSource<TRecord> : IEventSource
    where TRecord : struct
{
    private const int SelfTestKeyCapacity = 4096;

    private readonly EtwSourceOptions _options;
    private readonly Func<bool> _isElevated;
    private readonly Func<IEtwTrace<TRecord>> _traceFactory;
    private readonly IEventNormalizer<TRecord> _normalizer;
    private readonly string _requirement;
    private readonly Lock _keyGate = new();
    private readonly HashSet<string> _selfTestKeys = new(StringComparer.Ordinal);
    private readonly Queue<string> _selfTestOrder = new();
    private IEtwTrace<TRecord>? _trace;
    private long _lostFromEndedSessions;
    private int _running;
    private volatile bool _collectSelfTestKeys;

    private protected EtwEventSource(
        string sourceId,
        IReadOnlySet<SensorEventKind> kinds,
        string requirement,
        EtwSourceOptions options,
        Func<bool>? isElevated,
        TimeProvider? time,
        Func<IEtwTrace<TRecord>> traceFactory,
        IEventNormalizer<TRecord> normalizer)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceId);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.QueueCapacity, 16);
        ArgumentOutOfRangeException.ThrowIfNegative(options.MaxRecoveryAttempts);
        SourceId = sourceId;
        Kinds = kinds;
        _requirement = requirement;
        _options = options;
        Time = time ?? TimeProvider.System;
        _isElevated = isElevated ?? LUAV.Windows.Security.ProcessPrivileges.IsElevated;
        _traceFactory = traceFactory;
        _normalizer = normalizer;
        Health = new SensorHealthMonitor(sourceId, Time);
    }

    /// <inheritdoc/>
    public string SourceId { get; }

    /// <inheritdoc/>
    public IReadOnlySet<SensorEventKind> Kinds { get; }

    private protected SensorHealthMonitor Health { get; }

    private protected TimeProvider Time { get; }

    /// <inheritdoc/>
    public SensorCapability EvaluateCapability() => _isElevated()
        ? new SensorCapability(CapabilityAvailability.Available, _requirement)
        : new SensorCapability(CapabilityAvailability.Unavailable, _requirement, $"{SessionDescription} requires administrator rights.");

    /// <inheritdoc/>
    public SensorHealthReport GetHealth()
    {
        RefreshLost();
        return Health.GetHealth();
    }

    /// <summary>Human-readable name of the ETW session, used in health reasons.</summary>
    private protected abstract string SessionDescription { get; }

    /// <inheritdoc/>
    public async IAsyncEnumerable<SensorEvent> ReadEventsAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _running, 1) == 1)
        {
            throw new InvalidOperationException("The source is already being read.");
        }

        try
        {
            // A new read is a new run: a source stopped earlier can be started again.
            Health.BeginRun();
            OnRunStarting();
            var capability = EvaluateCapability();
            if (capability.Availability != CapabilityAvailability.Available)
            {
                Health.MarkUnavailable(capability.Reason ?? capability.Requirement);
                yield break;
            }

            var pipeline = new EventPipeline<TRecord>(SourceId, _normalizer, Health, _options.QueueCapacity, Enrich, Time);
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
                Health.MarkStopped(); // no effect if already Failed or Unavailable
            }
        }
        finally
        {
            Volatile.Write(ref _running, 0);
        }
    }

    /// <summary>Optional enrichment after normalisation (pipeline stage 4).</summary>
    private protected virtual SensorEvent Enrich(SensorEvent e) => e;

    /// <summary>Called at the start of every run, before the session starts; resets per-run state.</summary>
    private protected virtual void OnRunStarting()
    {
    }

    /// <summary>
    /// Raw-record filter run on the single ETW callback thread, before queueing. May rewrite the record (e.g. resolve
    /// a file name). Must be cheap and must not block.
    /// </summary>
    private protected virtual RecordDisposition Admit(ref TRecord record) => RecordDisposition.Queue;

    /// <summary>Key used by the visibility self-test to recognise its own event; null when the record cannot match.</summary>
    private protected abstract string? SelfTestKey(in TRecord record);

    /// <summary>Describes the self-test event for health reasons.</summary>
    private protected virtual string DescribeSelfTest(string key) => $"its own event ({key})";

    /// <summary>Causes one harmless, recognisable event and returns the key its record will carry.</summary>
    private protected abstract Task<string> TriggerSelfTestAsync(CancellationToken ct);

    private void OnRecord(TRecord record)
    {
        // Admit first: it may resolve names (registry handles, file keys) the self-test key is derived from.
        var disposition = Admit(ref record);
        if (_collectSelfTestKeys && SelfTestKey(record) is { } key)
        {
            NoteKey(key);
        }

        switch (disposition)
        {
            case RecordDisposition.Queue:
                _ = PipelineOf(record);
                break;
            case RecordDisposition.Filtered:
                Health.RecordFiltered();
                break;
            default:
                break; // provider bookkeeping (e.g. file-name table); never an observable event
        }
    }

    private EventPipeline<TRecord>? _pipeline;

    private bool PipelineOf(TRecord record) => Volatile.Read(ref _pipeline)?.Offer(record) ?? false;

    private void Supervise(EventPipeline<TRecord> pipeline, CancellationToken ct)
    {
        Volatile.Write(ref _pipeline, pipeline);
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
                    trace.Start(OnRecord);
                }
                catch (UnauthorizedAccessException ex)
                {
                    trace.Dispose();
                    Health.MarkUnavailable($"Access denied creating the {SessionDescription}: {ex.Message}");
                    return;
                }
#pragma warning disable CA1031 // Any start failure must be reported as sensor health, not crash the service.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    trace.Dispose();
                    failure = $"Failed to start the {SessionDescription}: {ex.GetType().Name}: {ex.Message}";
                }

                if (failure is null)
                {
                    Volatile.Write(ref _trace, trace);
                    if (ct.IsCancellationRequested)
                    {
                        trace.Stop();
                    }

                    Health.MarkRunning();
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

                var now = Time.GetUtcNow();
                failures.Enqueue(now);
                while (failures.Count > 0 && now - failures.Peek() > _options.RecoveryWindow)
                {
                    failures.Dequeue();
                }

                if (failures.Count > _options.MaxRecoveryAttempts)
                {
                    Health.MarkFailed($"{failure} Gave up after {_options.MaxRecoveryAttempts} recovery attempt(s) within {_options.RecoveryWindow.TotalMinutes:F0} min.");
                    return;
                }

                Health.MarkRecovering(failure);
                if (ct.WaitHandle.WaitOne(backoff))
                {
                    return;
                }

                backoff = TimeSpan.FromTicks(Math.Min(backoff.Ticks * 2, TimeSpan.FromSeconds(30).Ticks));
            }
        }
        finally
        {
            Volatile.Write(ref _pipeline, null);
            pipeline.Complete();
        }
    }

    private async Task SelfTestAsync(CancellationToken ct)
    {
        ClearKeys();
        _collectSelfTestKeys = true;
        try
        {
            var key = await TriggerSelfTestAsync(ct).ConfigureAwait(false);
            var deadline = Time.GetUtcNow() + _options.SelfTestTimeout;
            while (Time.GetUtcNow() < deadline)
            {
                if (SawKey(key))
                {
                    Health.MarkVisibilityVerified();
                    return;
                }

                await Task.Delay(100, ct).ConfigureAwait(false);
            }

            Health.MarkVisibilityUnverified($"visibility self-test failed: {DescribeSelfTest(key)} was not observed within {_options.SelfTestTimeout.TotalSeconds:F0}s");
        }
        catch (OperationCanceledException)
        {
            // Stopping; no verdict.
        }
#pragma warning disable CA1031 // The self-test trigger touches the OS (process, file, registry, socket); any failure is a health finding.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            Health.MarkVisibilityUnverified($"visibility self-test could not cause its event: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            _collectSelfTestKeys = false;
            ClearKeys();
        }
    }

    private void NoteKey(string key)
    {
        lock (_keyGate)
        {
            if (_selfTestKeys.Add(key))
            {
                _selfTestOrder.Enqueue(key);
                if (_selfTestOrder.Count > SelfTestKeyCapacity)
                {
                    _selfTestKeys.Remove(_selfTestOrder.Dequeue());
                }
            }
        }
    }

    private bool SawKey(string key)
    {
        lock (_keyGate)
        {
            return _selfTestKeys.Contains(key);
        }
    }

    private void ClearKeys()
    {
        lock (_keyGate)
        {
            _selfTestKeys.Clear();
            _selfTestOrder.Clear();
        }
    }

    private void RefreshLost()
    {
        var current = Volatile.Read(ref _trace)?.EventsLost ?? 0;
        var total = Interlocked.Read(ref _lostFromEndedSessions) + current;
        if (total > 0 || Volatile.Read(ref _trace) is not null)
        {
            Health.SetProviderLost(total);
        }
    }
}

/// <summary>What the ETW callback does with a raw record.</summary>
internal enum RecordDisposition
{
    /// <summary>Queue for normalisation and delivery.</summary>
    Queue,

    /// <summary>Discarded by design (coalesced, failed operation, unresolvable); counted as filtered.</summary>
    Filtered,

    /// <summary>Provider bookkeeping consumed by the source itself (not an endpoint event); not counted.</summary>
    Internal,
}