using System.Diagnostics;
using System.Threading.Channels;

using LUAV.Core.Health;
using LUAV.Core.Persistence;
using LUAV.Domain.Health;
using LUAV.Domain.Inspection;
using LUAV.Domain.Intelligence;
using LUAV.Domain.Results;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

namespace LUAV.Intelligence;

/// <summary>A diagnostic from the engine for the host to log (the library has no logging dependency).</summary>
public sealed record IntelligenceDiagnostic(bool Error, string Code, string Message);

/// <summary>
/// Hosts <see cref="IntelligenceCore"/>: a bounded, non-blocking ingestion queue that sensors offer events to, one
/// processing loop, an inspection worker that runs M5 off the ingestion path, and persistence of alert revisions and
/// telemetry gaps. A full queue drops the event, counts it, and records the drop as a telemetry gap; it never blocks a
/// sensor.
/// </summary>
public sealed class IntelligenceEngine : IHealthContributor, IDisposable
{
    private readonly IntelligenceCore _core;
    private readonly IIntelligenceStore? _store;
    private readonly Func<string, CancellationToken, Task<InspectionResult>>? _inspect;
    private readonly Func<IReadOnlyList<SensorHealthReport>>? _health;
    private readonly Action<IntelligenceDiagnostic>? _diagnostics;
    private readonly TimeProvider _time;
    private readonly Channel<SensorEvent> _events;
    private readonly Channel<string> _inspectionRequests;
    private readonly Channel<(string Path, InspectionResult Result, DateTimeOffset StartedAt)> _inspectionResults;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<Guid, Alerts.AlertChange> _unsaved = [];
    private long _queueDrops;
    private long _reportedDrops;
    private long _persistFailures;
    private string? _lastPersistError;
    private DateTimeOffset _lastHealth;
    private volatile bool _running;

    /// <summary>Creates an engine. Without a store nothing is persisted; without an inspector no files are inspected
    /// (both are reported in health rather than hidden).</summary>
    public IntelligenceEngine(
        IntelligenceCore core,
        IIntelligenceStore? store,
        Func<string, CancellationToken, Task<InspectionResult>>? inspect,
        Func<IReadOnlyList<SensorHealthReport>>? health,
        IntelligenceOptions? options = null,
        TimeProvider? time = null,
        Action<IntelligenceDiagnostic>? diagnostics = null)
    {
        ArgumentNullException.ThrowIfNull(core);
        _core = core;
        _store = store;
        _inspect = inspect;
        _health = health;
        _diagnostics = diagnostics;
        _time = time ?? TimeProvider.System;
        var o = options ?? new IntelligenceOptions();
        _events = Channel.CreateBounded<SensorEvent>(new BoundedChannelOptions(o.QueueCapacity) { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
        _inspectionRequests = Channel.CreateBounded<string>(new BoundedChannelOptions(o.MaxPendingInspections) { SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });
        _inspectionResults = Channel.CreateBounded<(string, InspectionResult, DateTimeOffset)>(new BoundedChannelOptions(o.MaxPendingInspections) { SingleReader = true, SingleWriter = true });
        QueueCapacity = o.QueueCapacity;
    }

    /// <summary>The core (read it only from the processing loop or after <see cref="RunAsync"/> has finished).</summary>
    public IntelligenceCore Core => _core;

    /// <summary>Ingestion queue capacity.</summary>
    public int QueueCapacity { get; }

    /// <summary>Events waiting in the ingestion queue.</summary>
    public int QueueDepth => _events.Reader.Count;

    /// <summary>Events dropped because the queue was full.</summary>
    public long QueueDrops => Interlocked.Read(ref _queueDrops);

    /// <summary>Offers an event without blocking. False when the queue is full (the drop is counted and recorded).</summary>
    public bool Offer(SensorEvent e)
    {
        if (_events.Writer.TryWrite(e))
        {
            return true;
        }

        Interlocked.Increment(ref _queueDrops);
        return false;
    }

    /// <summary>Runs until cancelled, then processes what is left and stops.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        _running = true;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var worker = _inspect is null ? Task.CompletedTask : InspectLoopAsync(stop.Token);
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(100), _time);
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                await StepAsync(flush: false, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        finally
        {
            _running = false;
            _inspectionRequests.Writer.TryComplete();
            await stop.CancelAsync().ConfigureAwait(false);
            try
            {
                await worker.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }

            // Graceful shutdown: what was accepted is processed and stored before returning.
            await StepAsync(flush: true, CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>One processing step (also used directly by tests and Foundry for deterministic runs).</summary>
    public async Task<CoreOutput> StepAsync(bool flush, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var now = _time.GetUtcNow();
            var drained = 0;
            while (drained < 65_536 && _events.Reader.TryRead(out var e))
            {
                _core.Ingest(e, now);
                drained++;
            }

            var drops = QueueDrops;
            _core.RecordQueueDrops(drops - _reportedDrops, now);
            _reportedDrops = drops;
            if (_health is not null && (now - _lastHealth >= TimeSpan.FromSeconds(5) || flush))
            {
                _core.ApplyHealth(_health(), now);
                _lastHealth = now;
            }

            var alerts = new List<Alerts.AlertChange>();
            var gaps = new List<TelemetryGap>();
            var requests = new List<string>();
            while (_inspectionResults.Reader.TryRead(out var done))
            {
                Collect(_core.ApplyInspection(done.Path, done.Result, done.StartedAt, now), alerts, gaps, requests);
            }

            var output = _core.Tick(now, flush);
            Collect(output, alerts, gaps, requests);
            foreach (var path in requests)
            {
                if (!_inspectionRequests.Writer.TryWrite(path))
                {
                    _core.Counters.InspectionsSkipped++;
                }
            }

            await PersistAsync(alerts, gaps, ct).ConfigureAwait(false);
            return output with { Alerts = alerts, Gaps = gaps, InspectionRequests = requests };
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Changes an alert's status through the store, serialized with processing so revisions never race.</summary>
    public async Task<Result<IntelAlert>> SetStatusAsync(Guid alertId, int expectedRevision, AlertStatus status, string actor, string reason, CancellationToken ct)
    {
        if (_store is null)
        {
            return new Error("intel.store.unavailable", "No intelligence store is configured.");
        }

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var result = await _store.SetStatusAsync(alertId, expectedRevision, status, actor, reason, ct).ConfigureAwait(false);
            if (result.IsSuccess)
            {
                _core.ApplyStatus(result.Value);
            }

            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public IEnumerable<ComponentHealth> CheckHealth(DateTimeOffset now)
    {
        var parts = new List<string>
        {
            $"{_core.Counters.Processed} events processed",
            $"{_core.Graph.Count} process instances",
            $"{_core.OpenAlerts.Count()} open alert(s)",
            $"queue {QueueDepth}/{QueueCapacity}",
        };
        var status = HealthStatus.Healthy;
        if (!_running)
        {
            status = HealthStatus.Unavailable;
            parts.Insert(0, "not running");
        }

        if (QueueDrops > 0)
        {
            status = Worse(status, HealthStatus.Degraded);
            parts.Add($"{QueueDrops} event(s) dropped (queue full)");
        }

        if (_store is null)
        {
            status = Worse(status, HealthStatus.Degraded);
            parts.Add("alerts not persisted (no store)");
        }
        else if (Interlocked.Read(ref _persistFailures) > 0 && _unsaved.Count > 0)
        {
            status = Worse(status, HealthStatus.Degraded);
            parts.Add($"{_unsaved.Count} alert revision(s) not yet stored: {_lastPersistError}");
        }

        if (_inspect is null)
        {
            status = Worse(status, HealthStatus.Degraded);
            parts.Add("file inspection not connected");
        }

        if (_core.Counters.RuleFailures > 0)
        {
            status = Worse(status, HealthStatus.Degraded);
            parts.Add($"{_core.Counters.RuleFailures} rule failure(s)");
        }

        yield return new ComponentHealth("intelligence", status, string.Join("; ", parts), now);
    }

    /// <inheritdoc />
    public void Dispose() => _gate.Dispose();

    private static HealthStatus Worse(HealthStatus a, HealthStatus b) => (int)b > (int)a ? b : a;

    private static void Collect(CoreOutput o, List<Alerts.AlertChange> alerts, List<TelemetryGap> gaps, List<string> requests)
    {
        alerts.AddRange(o.Alerts);
        gaps.AddRange(o.Gaps);
        requests.AddRange(o.InspectionRequests);
    }

    private async Task PersistAsync(List<Alerts.AlertChange> alerts, List<TelemetryGap> gaps, CancellationToken ct)
    {
        if (_store is null)
        {
            return;
        }

        foreach (var a in alerts)
        {
            _unsaved[a.Alert.Id] = a; // latest revision wins; earlier unsaved ones are superseded
        }

        foreach (var (id, change) in _unsaved.ToList())
        {
            var saved = await _store.SaveAlertAsync(change.Alert, change.Events, change.Processes, change.History, ct).ConfigureAwait(false);
            if (saved.IsSuccess || saved.Error!.Code == "intel.alert.duplicate")
            {
                _unsaved.Remove(id);
                continue;
            }

            Interlocked.Increment(ref _persistFailures);
            _lastPersistError = saved.Error.Message;
            _diagnostics?.Invoke(new IntelligenceDiagnostic(true, saved.Error.Code, $"Alert {id} revision {change.Alert.Revision} not stored: {saved.Error.Message}"));
        }

        if (gaps.Count > 0)
        {
            var g = await _store.AddGapsAsync(gaps, ct).ConfigureAwait(false);
            if (!g.IsSuccess)
            {
                _diagnostics?.Invoke(new IntelligenceDiagnostic(true, g.Error!.Code, $"{gaps.Count} telemetry gap record(s) not stored: {g.Error.Message}"));
            }
        }
    }

    private async Task InspectLoopAsync(CancellationToken ct)
    {
        await foreach (var path in _inspectionRequests.Reader.ReadAllAsync(ct).ConfigureAwait(false))
        {
            var startedAt = _time.GetUtcNow();
            InspectionResult result;
            var sw = Stopwatch.StartNew();
            try
            {
                result = await _inspect!(path, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // An inspection failure is reported; the worker continues with the next file.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                _diagnostics?.Invoke(new IntelligenceDiagnostic(true, "intel.inspection.failed", $"Inspection of {path} threw {ex.GetType().Name}: {ex.Message}"));
                continue;
            }

            _diagnostics?.Invoke(new IntelligenceDiagnostic(false, "intel.inspection.done", $"{path}: {result.Verdict} in {sw.ElapsedMilliseconds} ms"));
            await _inspectionResults.Writer.WriteAsync((path, result, startedAt), ct).ConfigureAwait(false);
        }
    }
}