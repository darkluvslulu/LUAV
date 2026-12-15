using LUAV.Sensor.Contracts;

namespace LUAV.Core.Sensors;

/// <summary>
/// Tracks event arrival for one sensor and reports loss of visibility when events stop
/// arriving within <see cref="StaleAfter"/>. Thread-safe.
/// </summary>
public sealed class SensorHealthMonitor : ISensorHealth
{
    private readonly Lock _gate = new();
    private readonly TimeProvider _time;
    private SensorHealthState _baseState = SensorHealthState.Unknown;
    private DateTimeOffset? _lastEventAt;
    private DateTimeOffset _startedAt;
    private long _eventCount;
    private long _droppedEvents;
    private long? _lostEvents;
    private string? _reason;

    /// <summary>Creates a monitor.</summary>
    /// <param name="sourceId">Provider identifier.</param>
    /// <param name="staleAfter">Silence longer than this is reported as <see cref="SensorHealthState.Stale"/>.</param>
    /// <param name="time">Clock; defaults to the system clock.</param>
    public SensorHealthMonitor(string sourceId, TimeSpan staleAfter, TimeProvider? time = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceId);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(staleAfter, TimeSpan.Zero);
        SourceId = sourceId;
        StaleAfter = staleAfter;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>Provider identifier.</summary>
    public string SourceId { get; }

    /// <summary>Maximum silence before visibility is considered lost.</summary>
    public TimeSpan StaleAfter { get; }

    /// <summary>Marks the provider as started; it stays <see cref="SensorHealthState.Starting"/> until an event arrives.</summary>
    public void MarkStarted()
    {
        lock (_gate)
        {
            if (_baseState is SensorHealthState.Unavailable)
            {
                return; // Unavailable is terminal: prerequisites do not appear by restarting.
            }

            _baseState = SensorHealthState.Starting;
            _startedAt = _time.GetUtcNow();
            _reason = null;
        }
    }

    /// <summary>Records that an event was received.</summary>
    public void RecordEvent()
    {
        lock (_gate)
        {
            if (_baseState is SensorHealthState.Unavailable or SensorHealthState.Faulted or SensorHealthState.Unknown)
            {
                return;
            }

            _lastEventAt = _time.GetUtcNow();
            _eventCount++;
            _baseState = SensorHealthState.Healthy;
        }
    }

    /// <summary>Records events that were lost before reaching the engine.</summary>
    public void RecordDropped(long count = 1)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        lock (_gate)
        {
            _droppedEvents += count;
        }
    }

    /// <summary>Sets the total events the underlying provider reports as lost (cumulative).</summary>
    public void SetProviderLost(long total)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(total);
        lock (_gate)
        {
            _lostEvents = total;
        }
    }

    /// <summary>Marks the provider as unable to run here.</summary>
    public void MarkUnavailable(string reason) => SetTerminal(SensorHealthState.Unavailable, reason);

    /// <summary>Marks the provider as failed.</summary>
    public void MarkFaulted(string reason) => SetTerminal(SensorHealthState.Faulted, reason);

    /// <inheritdoc />
    public SensorHealthReport GetHealth()
    {
        lock (_gate)
        {
            var now = _time.GetUtcNow();
            var state = _baseState;
            var reason = _reason;

            var silentSince = _baseState switch
            {
                SensorHealthState.Healthy => _lastEventAt,
                SensorHealthState.Starting => _startedAt,
                _ => null,
            };

            if (silentSince is { } since && now - since > StaleAfter)
            {
                state = SensorHealthState.Stale;
                reason = $"No events for {(now - since).TotalSeconds:F0}s (limit {StaleAfter.TotalSeconds:F0}s).";
            }

            return new SensorHealthReport(SourceId, state, _lastEventAt, _eventCount, _droppedEvents, _lostEvents, reason);
        }
    }

    private void SetTerminal(SensorHealthState state, string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        lock (_gate)
        {
            _baseState = state;
            _reason = reason;
        }
    }
}
