using LUAV.Core.Sensors;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

namespace LUAV.Tests.Unit;

/// <summary>Raw test record: a PID (negative = malformed) and an action code (0 = unrecognised).</summary>
internal readonly record struct RawItem(int Pid, int Code);

internal sealed class RawNormalizer : IEventNormalizer<RawItem>
{
    public SensorEvent? Normalize(RawItem raw, EventEnvelope envelope) => raw.Code == 0 ? null : new ProcessEvent
    {
        EventId = Guid.CreateVersion7(),
        SourceId = envelope.SourceId,
        Sequence = envelope.Sequence,
        Timestamp = envelope.ReceivedAt,
        ReceivedAt = envelope.ReceivedAt,
        Action = EventAction.ProcessStart,
        Process = new ProcessIdentity(raw.Pid, envelope.ReceivedAt),
    };
}

public sealed class EventPipelineTests
{
    private static (EventPipeline<RawItem> Pipeline, SensorHealthMonitor Health) Create(int capacity = 16, Func<SensorEvent, SensorEvent>? enrich = null)
    {
        var health = new SensorHealthMonitor("pipe");
        health.MarkRunning();
        return (new EventPipeline<RawItem>("pipe", new RawNormalizer(), health, capacity, enrich), health);
    }

    private static async Task<List<SensorEvent>> Drain(EventPipeline<RawItem> p)
    {
        var list = new List<SensorEvent>();
        await foreach (var e in p.ReadAllAsync(TestContext.Current.CancellationToken))
        {
            list.Add(e);
        }

        return list;
    }

    [Fact]
    public async Task Preserves_arrival_order_with_increasing_sequences()
    {
        var (p, _) = Create();
        for (var i = 1; i <= 10; i++)
        {
            Assert.True(p.Offer(new RawItem(i, 1)));
        }

        p.Complete();
        var events = await Drain(p);
        Assert.Equal(Enumerable.Range(1, 10), events.Select(e => ((ProcessEvent)e).Process!.Value.ProcessId));
        Assert.Equal(Enumerable.Range(1, 10).Select(i => (long)i), events.Select(e => e.Sequence));
    }

    [Fact]
    public async Task Saturation_drops_newest_without_blocking_and_reports_loss()
    {
        var (p, health) = Create(capacity: 16);
        var offered = Enumerable.Range(1, 100).Select(i => p.Offer(new RawItem(i, 1))).ToList(); // nobody reading
        Assert.Equal(16, offered.Count(x => x));
        Assert.Equal(16, p.Depth);

        var h = health.GetHealth();
        Assert.Equal(SensorHealthState.Degraded, h.State);
        Assert.Equal(84, h.Metrics.Dropped);
        Assert.Equal(100, h.Metrics.Received);
        Assert.Equal(16, h.Metrics.QueueDepth);
        Assert.Equal(16, h.Metrics.QueueCapacity);

        p.Complete();
        var events = await Drain(p);
        Assert.Equal(16, events.Count);
        Assert.Equal(Enumerable.Range(1, 16), events.Select(e => ((ProcessEvent)e).Process!.Value.ProcessId)); // oldest kept
    }

    [Fact]
    public async Task Dropped_and_rejected_events_leave_sequence_gaps()
    {
        var (p, health) = Create();
        p.Offer(new RawItem(1, 1));
        p.Offer(new RawItem(2, 0));  // unrecognised
        p.Offer(new RawItem(-3, 1)); // fails validation (negative pid)
        p.Offer(new RawItem(4, 1));
        p.Complete();

        var events = await Drain(p);
        Assert.Equal([1L, 4L], events.Select(e => e.Sequence));
        var m = health.GetHealth().Metrics;
        Assert.Equal(2, m.Rejected);
        Assert.Equal("event.process.invalid", m.LastRejectReason);
        Assert.Equal(2, m.Delivered);
    }

    [Fact]
    public async Task Enrichment_is_applied_before_validation()
    {
        var (p, _) = Create(enrich: e => ((ProcessEvent)e) with { CommandLine = "cmd /c x", Enrichment = EnrichmentStatus.Complete });
        p.Offer(new RawItem(5, 1));
        p.Complete();
        var e = Assert.IsType<ProcessEvent>(Assert.Single(await Drain(p)));
        Assert.Equal("cmd /c x", e.CommandLine);
        Assert.Equal(EnrichmentStatus.Complete, e.Enrichment);
    }

    [Fact]
    public async Task Cancellation_ends_reading_promptly()
    {
        var (p, _) = Create();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var _ in p.ReadAllAsync(cts.Token))
            {
            }
        });
    }

    [Fact]
    public void Offers_after_completion_are_counted_as_dropped()
    {
        var (p, health) = Create();
        p.Complete();
        Assert.False(p.Offer(new RawItem(1, 1)));
        Assert.Equal(1, health.GetHealth().Metrics.Dropped);
    }
}

public sealed class ProcessIdentityTests
{
    private static readonly DateTimeOffset T = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Same_pid_alone_is_not_the_same_instance()
    {
        Assert.False(new ProcessIdentity(10, null).SameInstanceAs(new ProcessIdentity(10, null)));
        Assert.False(new ProcessIdentity(10, T).SameInstanceAs(new ProcessIdentity(10, null)));
        Assert.Null(new ProcessIdentity(10, null).InstanceKey);
    }

    [Fact]
    public void Start_time_distinguishes_reused_pids()
    {
        Assert.True(new ProcessIdentity(10, T).SameInstanceAs(new ProcessIdentity(10, T)));
        Assert.False(new ProcessIdentity(10, T).SameInstanceAs(new ProcessIdentity(10, T.AddSeconds(1))));
        Assert.NotEqual(new ProcessIdentity(10, T).InstanceKey, new ProcessIdentity(10, T.AddSeconds(1)).InstanceKey);
    }

    [Fact]
    public void Sequence_number_takes_precedence_when_both_have_it()
    {
        Assert.True(new ProcessIdentity(10, T, 5).SameInstanceAs(new ProcessIdentity(10, null, 5)));
        Assert.False(new ProcessIdentity(10, T, 5).SameInstanceAs(new ProcessIdentity(10, T, 6)));
        Assert.Equal("10#5", new ProcessIdentity(10, T, 5).InstanceKey);
    }
}