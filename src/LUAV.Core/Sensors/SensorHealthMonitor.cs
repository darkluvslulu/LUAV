using LUAV.Sensor.Contracts;

namespace LUAV.Core.Sensors;

/// <summary>
/// Tracks one sensor's lifecycle and counters and derives its <see cref="SensorHealthState"/>. Thread-safe.
/// <para>
/// Silence is never treated as failure: a quiet machine produces few events. A running sensor becomes
/// <see cref="SensorHealthState.Degraded"/> only on provider-specific evidence — drops, provider-reported loss,
/// a failed visibility self-test, or a recent recovery — within <see cref="LossWindow"/>.
/// </para>
/// </summary>
public sealed class SensorHealthMonitor : ISensorHealth
{
    private readonly Lock _gate = new();
    private readonly TimeProvider _time;
    private readonly long[] _perSecond = new long[60];
    private readonly long[] _secondStamp = new long[60];
    private SensorHealthState _state = SensorHealthState.Unknown;
    private string? _reason;
    private DateTimeOffset? _lastEventAt;
    private DateTimeOffset? _lastLossAt;
    private DateTimeOffset? _lastRecoveryAt;
    private string? _lastRecoveryReason;
    private string? _visibilityProblem;
    private DateTimeOffset? _visibilityVerifiedAt;
    private string? _lastRejectReason;
    private long _received;
    private long _delivered;
    private long _dropped;
    private long? _lost;
    private long _rejected;
    private long _filtered;
    private int _recoveryAttempts;
    private double _latencySumMs;
    private double _latencyMaxMs;
    private double _normalizeSumMicros;
    private Func<int>? _queueDepth;
    private int _queueCapacity;

    /// <summary>Creates a monitor.</summary>
    /// <param name="sourceId">Provider identifier.</param>
    /// <param name="time">Clock.</param>
    /// <param name="lossWindow">How long drops, loss or a recovery keep the sensor Degraded. Default 5 minutes.</param>
    public SensorHealthMonitor(string sourceId, TimeProvider? time = null, TimeSpan? lossWindow = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceId);
        SourceId = sourceId;
        _time = time ?? TimeProvider.System;
        LossWindow = lossWindow ?? TimeSpan.FromMinutes(5);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(LossWindow, TimeSpan.Zero);
    }

    /// <summary>Provider identifier.</summary>
    public string SourceId { get; }

    /// <summary>How long loss or recovery evidence keeps a running sensor Degraded.</summary>
    public TimeSpan LossWindow { get; }

    /// <summary>Connects a live queue-depth gauge.</summary>
    public void AttachQueue(Func<int> depth, int capacity)
    {
        lock (_gate)
        {
            _queueDepth = depth;
            _queueCapacity = capacity;
        }
    }

    /// <summary>The provider is being started.</summary>
    public void MarkStarting() => Transition(SensorHealthState.Starting, null, allowFromTerminal: false);

    /// <summary>
    /// A new run of the provider begins (first start or a restart after Stopped, Failed or Unavailable). Unlike
    /// <see cref="MarkStarting"/> this leaves a terminal state on purpose; per-run findings (visibility verdict,
    /// recent recovery) are cleared, cumulative counters are kept.
    /// </summary>
    public void BeginRun()
    {
        lock (_gate)
        {
            _state = SensorHealthState.Starting;
            _reason = null;
            _visibilityProblem = null;
            _visibilityVerifiedAt = null;
            _lastRecoveryAt = null;
            _lastRecoveryReason = null;
        }
    }

    /// <summary>The provider confirmed it is running (e.g. its trace session is active).</summary>
    public void MarkRunning() => Transition(SensorHealthState.Healthy, null, allowFromTerminal: false);

    /// <summary>The provider failed and a restart is being attempted.</summary>
    public void MarkRecovering(string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        lock (_gate)
        {
            if (IsTerminal(_state))
            {
                return;
            }

            _recoveryAttempts++;
            _lastRecoveryAt = _time.GetUtcNow();
            _lastRecoveryReason = reason;
            _state = SensorHealthState.Degraded;
            _reason = reason;
        }
    }

    /// <summary>The visibility self-test observed the expected event.</summary>
    public void MarkVisibilityVerified()
    {
        lock (_gate)
        {
            _visibilityVerifiedAt = _time.GetUtcNow();
            _visibilityProblem = null;
        }
    }

    /// <summary>The visibility self-test did not observe the expected event.</summary>
    public void MarkVisibilityUnverified(string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        lock (_gate)
        {
            _visibilityProblem = reason;
        }
    }

    /// <summary>Cannot run here (permission, eligibility, OS). Terminal.</summary>
    public void MarkUnavailable(string reason) => Transition(SensorHealthState.Unavailable, reason, allowFromTerminal: false);

    /// <summary>Failed and gave up. Terminal.</summary>
    public void MarkFailed(string reason) => Transition(SensorHealthState.Failed, reason, allowFromTerminal: false);

    /// <summary>Stopped deliberately. Does not overwrite Unavailable or Failed.</summary>
    public void MarkStopped() => Transition(SensorHealthState.Stopped, "Stopped.", allowFromTerminal: false);

    /// <summary>
    /// Raw events the provider discarded by design before queueing (coalesced duplicates, writes to files whose
    /// name is unknown). Not loss: reported separately so it stays visible.
    /// </summary>
    public void RecordFiltered(long count = 1)
    {
        lock (_gate)
        {
            _filtered += count;
        }
    }

    /// <summary>A raw event arrived from the provider.</summary>
    public void RecordReceived()
    {
        lock (_gate)
        {
            _received++;
        }
    }

    /// <summary>A normalised, validated event was delivered.</summary>
    /// <param name="eventTimestamp">The event's own timestamp, for ingest latency.</param>
    /// <param name="processingMicros">Normalisation + enrichment + validation time.</param>
    public void RecordDelivered(DateTimeOffset eventTimestamp, double processingMicros)
    {
        lock (_gate)
        {
            var now = _time.GetUtcNow();
            _delivered++;
            _lastEventAt = now;
            var latency = Math.Max(0, (now - eventTimestamp).TotalMilliseconds);
            _latencySumMs += latency;
            _latencyMaxMs = Math.Max(_latencyMaxMs, latency);
            _normalizeSumMicros += processingMicros;
            var second = now.ToUnixTimeSeconds();
            var slot = (int)(second % 60);
            if (_secondStamp[slot] != second)
            {
                _secondStamp[slot] = second;
                _perSecond[slot] = 0;
            }

            _perSecond[slot]++;
        }
    }

    /// <summary>An event was discarded because the bounded queue was full.</summary>
    public void RecordDropped(long count = 1)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        lock (_gate)
        {
            _dropped += count;
            _lastLossAt = _time.GetUtcNow();
        }
    }

    /// <summary>A raw event was unrecognised or failed validation.</summary>
    public void RecordRejected(string reason)
    {
        lock (_gate)
        {
            _rejected++;
            _lastRejectReason = reason;
        }
    }

    /// <summary>Sets the provider's own cumulative lost-event count (e.g. ETW buffer loss).</summary>
    public void SetProviderLost(long total)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(total);
        lock (_gate)
        {
            if (total > (_lost ?? 0))
            {
                _lastLossAt = _time.GetUtcNow();
            }

            _lost = Math.Max(total, _lost ?? 0);
        }
    }

    /// <inheritdoc />
    public SensorHealthReport GetHealth()
    {
        lock (_gate)
        {
            var now = _time.GetUtcNow();
            var state = _state;
            var reason = _reason;
            if (state == SensorHealthState.Healthy || (state == SensorHealthState.Degraded && _lastRecoveryAt is not null))
            {
                (state, reason) = RunningState(now);
            }

            return new SensorHealthReport(SourceId, state, _lastEventAt, Metrics(now), reason);
        }
    }

    private (SensorHealthState, string?) RunningState(DateTimeOffset now)
    {
        var problems = new List<string>();
        if (_lastRecoveryAt is { } r && now - r < LossWindow)
        {
            problems.Add($"recovered from a provider failure at {r:HH:mm:ss}Z ({_recoveryAttempts} recovery attempt(s)): {_lastRecoveryReason}");
        }

        if (_lastLossAt is { } l && now - l < LossWindow)
        {
            problems.Add($"events lost in the last {LossWindow.TotalMinutes:F0} min (dropped {_dropped}, provider-lost {_lost?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "n/a"})");
        }

        if (_visibilityProblem is { } v)
        {
            problems.Add(v);
        }

        if (problems.Count > 0)
        {
            return (SensorHealthState.Degraded, string.Join("; ", problems));
        }

        var notes = new List<string>();
        if (_delivered == 0)
        {
            notes.Add("running; no events delivered yet (a quiet machine is not a failure)");
        }

        if (_visibilityVerifiedAt is null)
        {
            notes.Add("visibility self-test not yet confirmed");
        }

        return (SensorHealthState.Healthy, notes.Count == 0 ? null : string.Join("; ", notes));
    }

    private SensorMetrics Metrics(DateTimeOffset now)
    {
        var nowSecond = now.ToUnixTimeSeconds();
        long recent = 0;
        for (var i = 0; i < 60; i++)
        {
            if (nowSecond - _secondStamp[i] < 60)
            {
                recent += _perSecond[i];
            }
        }

        return new SensorMetrics(
            _received,
            _delivered,
            _dropped,
            _lost,
            _rejected,
            _queueDepth?.Invoke() ?? 0,
            _queueCapacity,
            Math.Round(recent / 60.0, 2),
            _delivered == 0 ? 0 : Math.Round(_latencySumMs / _delivered, 3),
            Math.Round(_latencyMaxMs, 3),
            _delivered == 0 ? 0 : Math.Round(_normalizeSumMicros / _delivered, 2),
            _recoveryAttempts,
            _lastRejectReason,
            _filtered);
    }

    private void Transition(SensorHealthState state, string? reason, bool allowFromTerminal)
    {
        lock (_gate)
        {
            if (!allowFromTerminal && IsTerminal(_state))
            {
                return; // Unavailable/Failed/Stopped are not undone by late callbacks.
            }

            _state = state;
            _reason = reason;
        }
    }

    private static bool IsTerminal(SensorHealthState s) => s is SensorHealthState.Unavailable or SensorHealthState.Failed or SensorHealthState.Stopped;
}