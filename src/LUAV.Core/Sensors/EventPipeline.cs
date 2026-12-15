using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading.Channels;

using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

namespace LUAV.Core.Sensors;

/// <summary>
/// Decouples a provider's callback thread from event processing.
/// <para>
/// <see cref="Offer"/> never blocks: it assigns a sequence number and enqueues into a bounded queue. When the
/// queue is full the event is dropped and counted (drop-newest), so a slow consumer can never stall the
/// provider (an ETW callback must not block) and memory stays bounded. Dropped and rejected events consume
/// sequence numbers, so loss is visible to consumers as gaps.
/// </para>
/// <para>
/// <see cref="ReadAllAsync"/> normalises, optionally enriches, validates and yields events in arrival order.
/// Unrecognised or invalid events are rejected and counted, never repaired.
/// </para>
/// </summary>
/// <typeparam name="TRaw">Provider-native record type.</typeparam>
public sealed class EventPipeline<TRaw>
{
    private readonly string _sourceId;
    private readonly IEventNormalizer<TRaw> _normalizer;
    private readonly Func<SensorEvent, SensorEvent>? _enrich;
    private readonly SensorHealthMonitor _health;
    private readonly TimeProvider _time;
    private readonly Channel<(TRaw Raw, long Sequence, DateTimeOffset ReceivedAt)> _queue;
    private long _sequence;

    /// <summary>Creates a pipeline.</summary>
    /// <param name="sourceId">Provider identifier stamped on every event.</param>
    /// <param name="normalizer">Provider-specific normaliser.</param>
    /// <param name="health">Health monitor that receives the counters.</param>
    /// <param name="capacity">Bounded queue capacity (at least 16).</param>
    /// <param name="enrich">Optional enrichment applied after normalisation (must not throw).</param>
    /// <param name="time">Clock.</param>
    public EventPipeline(string sourceId, IEventNormalizer<TRaw> normalizer, SensorHealthMonitor health, int capacity, Func<SensorEvent, SensorEvent>? enrich = null, TimeProvider? time = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceId);
        ArgumentNullException.ThrowIfNull(normalizer);
        ArgumentNullException.ThrowIfNull(health);
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 16);
        _sourceId = sourceId;
        _normalizer = normalizer;
        _health = health;
        _enrich = enrich;
        _time = time ?? TimeProvider.System;
        Capacity = capacity;
        _queue = Channel.CreateBounded<(TRaw, long, DateTimeOffset)>(new BoundedChannelOptions(capacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait, // TryWrite returns false when full; the drop is counted.
        });
        health.AttachQueue(() => _queue.Reader.Count, capacity);
    }

    /// <summary>Queue capacity.</summary>
    public int Capacity { get; }

    /// <summary>Current queue depth.</summary>
    public int Depth => _queue.Reader.Count;

    /// <summary>Enqueues a raw event without blocking. Returns false if it was dropped (queue full or completed).</summary>
    public bool Offer(TRaw raw)
    {
        var seq = Interlocked.Increment(ref _sequence);
        _health.RecordReceived();
        if (_queue.Writer.TryWrite((raw, seq, _time.GetUtcNow())))
        {
            return true;
        }

        _health.RecordDropped();
        return false;
    }

    /// <summary>No more events will be offered; <see cref="ReadAllAsync"/> ends after draining.</summary>
    public void Complete() => _queue.Writer.TryComplete();

    /// <summary>Yields processed events in arrival order until <see cref="Complete"/> is called and the queue is drained, or cancellation.</summary>
    public async IAsyncEnumerable<SensorEvent> ReadAllAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await foreach (var (raw, seq, receivedAt) in _queue.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
        {
            var started = Stopwatch.GetTimestamp();
            var evt = _normalizer.Normalize(raw, new EventEnvelope(_sourceId, seq, receivedAt));
            if (evt is null)
            {
                _health.RecordRejected("unrecognised event");
                continue;
            }

            if (_enrich is not null)
            {
                evt = _enrich(evt);
            }

            var valid = SensorEventValidator.Validate(evt, _time.GetUtcNow());
            if (!valid.IsSuccess)
            {
                _health.RecordRejected(valid.Error!.Code);
                continue;
            }

            _health.RecordDelivered(evt.Timestamp, Stopwatch.GetElapsedTime(started).TotalMicroseconds);
            yield return evt;
        }
    }
}