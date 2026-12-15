using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers.Etw;
using LUAV.Windows.Processes;

namespace LUAV.Tests.Windows;

/// <summary>
/// Scripted test double for the ETW session (test-only; production uses the real ETW session). Emits the given
/// records from <see cref="Process"/>, then either waits for <see cref="Stop"/> or ends/throws as scripted.
/// </summary>
internal sealed class ScriptedTrace(IReadOnlyList<KernelProcessRecord> records, ScriptedTrace.Ending ending = ScriptedTrace.Ending.WaitForStop, Exception? startError = null, long? lost = null) : IKernelProcessTrace
{
    public enum Ending
    {
        WaitForStop,
        EndUnexpectedly,
        Throw,
    }

    private readonly ManualResetEventSlim _stopped = new();
    private Action<KernelProcessRecord>? _onRecord;

    public bool StopCalled { get; private set; }

    public bool Disposed { get; private set; }

    public long? EventsLost => lost;

    public void Start(Action<KernelProcessRecord> onRecord)
    {
        if (startError is not null)
        {
            throw startError;
        }

        _onRecord = onRecord;
    }

    public void Process()
    {
        foreach (var r in records)
        {
            _onRecord!(r);
        }

        switch (ending)
        {
            case Ending.EndUnexpectedly:
                return;
            case Ending.Throw:
                throw new InvalidOperationException("simulated provider failure");
            default:
                _stopped.Wait(TimeSpan.FromSeconds(30));
                return;
        }
    }

    public void Stop()
    {
        StopCalled = true;
        _stopped.Set();
    }

    public void Dispose()
    {
        Disposed = true;
        _stopped.Dispose();
    }
}

public sealed class EtwProcessEventSourceTests
{
    private static readonly DateTimeOffset T = DateTimeOffset.UtcNow.AddSeconds(-1);

    private static KernelProcessRecord Start(int pid, ulong seq) => new(1, T, pid, seq, T.AddMilliseconds(-1), 4, 1, 1, $@"C:\p{pid}.exe");

    private static KernelProcessRecord Stop(int pid, ulong seq) => new(2, T, pid, seq, null, null, null, null, $@"C:\p{pid}.exe", 0);

    private static ProcessInspection Inspected(int pid, DateTimeOffset start, bool cmd) =>
        new(EnrichmentStatus.Complete, start, cmd ? $"p{pid}.exe --flag" : null, "S-1-5-21-1-2-3-1001", null);

    private static EtwProcessEventSource Source(
        Func<IKernelProcessTrace> factory,
        EtwProcessSourceOptions? options = null,
        Func<int, DateTimeOffset, bool, ProcessInspection>? inspect = null,
        Func<CancellationToken, Task<int>>? canary = null) =>
        new(options ?? new EtwProcessSourceOptions { VisibilitySelfTest = false, InitialBackoff = TimeSpan.FromMilliseconds(10) },
            isElevated: () => true, time: null, factory, inspect ?? Inspected, canary);

    private static async Task<List<SensorEvent>> Read(EtwProcessEventSource s, int take, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        var list = new List<SensorEvent>();
        try
        {
            await foreach (var e in s.ReadEventsAsync(cts.Token))
            {
                list.Add(e);
                if (list.Count == take)
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }

        return list;
    }

    [Fact]
    public async Task Delivers_normalised_enriched_events_in_order_and_stops_cleanly()
    {
        var trace = new ScriptedTrace([Start(10, 1), Start(11, 2), Stop(10, 1)]);
        var source = Source(() => trace);

        var events = (await Read(source, 3, TimeSpan.FromSeconds(10))).Cast<ProcessEvent>().ToList();

        Assert.Equal([(EventAction.ProcessStart, 10), (EventAction.ProcessStart, 11), (EventAction.ProcessStop, 10)], events.Select(e => (e.Action, e.Process!.Value.ProcessId)));
        Assert.Equal([1L, 2L, 3L], events.Select(e => e.Sequence));
        Assert.Equal("p10.exe --flag", events[0].CommandLine);
        Assert.Equal(EnrichmentStatus.Complete, events[0].Enrichment);
        Assert.Equal(EnrichmentStatus.NotAttempted, events[2].Enrichment); // stops are not enriched
        Assert.True(trace.StopCalled);
        Assert.True(trace.Disposed);
        Assert.Equal(SensorHealthState.Stopped, source.GetHealth().State);
    }

    [Fact]
    public async Task Command_line_capture_can_be_disabled()
    {
        var source = Source(() => new ScriptedTrace([Start(10, 1)]), new EtwProcessSourceOptions { VisibilitySelfTest = false, CaptureCommandLine = false });
        var e = Assert.IsType<ProcessEvent>(Assert.Single(await Read(source, 1, TimeSpan.FromSeconds(10))));
        Assert.Null(e.CommandLine);
        Assert.NotNull(e.UserSid);
    }

    [Fact]
    public async Task Identity_mismatch_attaches_nothing()
    {
        var source = Source(() => new ScriptedTrace([Start(10, 1)]), inspect: (_, _, _) => new ProcessInspection(EnrichmentStatus.IdentityMismatch, DateTimeOffset.UtcNow, null, null, "reused"));
        var e = Assert.IsType<ProcessEvent>(Assert.Single(await Read(source, 1, TimeSpan.FromSeconds(10))));
        Assert.Equal(EnrichmentStatus.IdentityMismatch, e.Enrichment);
        Assert.Null(e.CommandLine);
        Assert.Null(e.UserSid);
    }

    [Fact]
    public async Task Not_elevated_is_unavailable_and_yields_nothing()
    {
        var created = false;
        var source = new EtwProcessEventSource(null, () => false, null, () =>
        {
            created = true;
            return new ScriptedTrace([]);
        }, Inspected, null);

        Assert.Empty(await Read(source, 1, TimeSpan.FromSeconds(5)));
        var h = source.GetHealth();
        Assert.Equal(SensorHealthState.Unavailable, h.State);
        Assert.Contains("administrator", h.Reason, StringComparison.Ordinal);
        Assert.False(created);
    }

    [Fact]
    public async Task Permission_failure_at_session_start_is_unavailable()
    {
        var source = Source(() => new ScriptedTrace([], startError: new UnauthorizedAccessException("denied")));
        Assert.Empty(await Read(source, 1, TimeSpan.FromSeconds(5)));
        Assert.Equal(SensorHealthState.Unavailable, source.GetHealth().State);
    }

    [Fact]
    public async Task Unexpected_session_end_is_recovered_and_reported_degraded()
    {
        var calls = 0;
        var source = Source(() => ++calls == 1
            ? new ScriptedTrace([Start(10, 1)], ScriptedTrace.Ending.EndUnexpectedly)
            : new ScriptedTrace([Start(11, 2)]));

        var events = await Read(source, 2, TimeSpan.FromSeconds(10));

        Assert.Equal([10, 11], events.Cast<ProcessEvent>().Select(e => e.Process!.Value.ProcessId));
        Assert.Equal(2, calls);
        var metrics = source.GetHealth().Metrics;
        Assert.Equal(1, metrics.RecoveryAttempts);
    }

    [Fact]
    public async Task Health_is_degraded_while_recovering()
    {
        var calls = 0;
        var source = Source(() => ++calls == 1
            ? new ScriptedTrace([], ScriptedTrace.Ending.Throw)
            : new ScriptedTrace([Start(11, 2)]));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var e = source.ReadEventsAsync(cts.Token).GetAsyncEnumerator(cts.Token);
        Assert.True(await e.MoveNextAsync());
        var h = source.GetHealth();
        Assert.Equal(SensorHealthState.Degraded, h.State);
        Assert.Contains("simulated provider failure", h.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Repeated_failures_end_in_failed_state()
    {
        var calls = 0;
        var source = Source(
            () =>
            {
                calls++;
                return new ScriptedTrace([], ScriptedTrace.Ending.Throw);
            },
            new EtwProcessSourceOptions { VisibilitySelfTest = false, MaxRecoveryAttempts = 2, InitialBackoff = TimeSpan.FromMilliseconds(5) });

        Assert.Empty(await Read(source, 1, TimeSpan.FromSeconds(10)));
        var h = source.GetHealth();
        Assert.Equal(SensorHealthState.Failed, h.State);
        Assert.Equal(3, calls); // first run + 2 recovery attempts
        Assert.Contains("Gave up after 2", h.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Provider_reported_loss_is_surfaced()
    {
        var source = Source(() => new ScriptedTrace([Start(10, 1)], lost: 5));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var e = source.ReadEventsAsync(cts.Token).GetAsyncEnumerator(cts.Token);
        Assert.True(await e.MoveNextAsync());
        var h = source.GetHealth();
        Assert.Equal(5, h.Metrics.Lost);
        Assert.Equal(SensorHealthState.Degraded, h.State);
    }

    [Fact]
    public async Task Slow_consumer_side_causes_bounded_counted_drops_not_blocking()
    {
        using var gate = new ManualResetEventSlim();
        var records = Enumerable.Range(1, 200).Select(i => Start(1000 + i, (ulong)i)).ToList();
        var trace = new ScriptedTrace(records);
        var source = Source(() => trace, new EtwProcessSourceOptions { VisibilitySelfTest = false, QueueCapacity = 16 }, inspect: (pid, start, cmd) =>
        {
            gate.Wait(TimeSpan.FromSeconds(10)); // processing stalls on the first event
            return Inspected(pid, start, cmd);
        });

        using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var reading = Task.Run(
            async () =>
            {
                var list = new List<SensorEvent>();
                try
                {
                    await foreach (var e in source.ReadEventsAsync(readCts.Token))
                    {
                        list.Add(e);
                    }
                }
                catch (OperationCanceledException)
                {
                }

                return list;
            },
            TestContext.Current.CancellationToken);
        SpinWait.SpinUntil(() => source.GetHealth().Metrics.Received == 200, TimeSpan.FromSeconds(10)); // producer was never blocked
        var h = source.GetHealth();
        Assert.Equal(200, h.Metrics.Received);
        Assert.True(h.Metrics.Dropped >= 200 - 16 - 1, $"dropped {h.Metrics.Dropped}");
        Assert.True(h.Metrics.QueueDepth <= 16);
        Assert.Equal(SensorHealthState.Degraded, h.State);
        gate.Set();
        var expected = 200 - h.Metrics.Dropped;
        Assert.True(SpinWait.SpinUntil(() => source.GetHealth().Metrics.Delivered == expected, TimeSpan.FromSeconds(10)));
        await readCts.CancelAsync(); // a deliberate stop (an external trace.Stop() would correctly count as a failure)
        var delivered = await reading;
        Assert.Equal(expected, delivered.Count);
        Assert.Equal(0, source.GetHealth().Metrics.RecoveryAttempts);
    }

    [Fact]
    public async Task Visibility_self_test_passes_when_canary_start_is_observed()
    {
        var source = Source(
            () => new ScriptedTrace([Start(4242, 9)]),
            new EtwProcessSourceOptions { VisibilitySelfTest = true, SelfTestTimeout = TimeSpan.FromSeconds(5) },
            canary: _ => Task.FromResult(4242));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var e = source.ReadEventsAsync(cts.Token).GetAsyncEnumerator(cts.Token);
        Assert.True(await e.MoveNextAsync());
        Assert.True(SpinWait.SpinUntil(() => source.GetHealth().Reason is null, TimeSpan.FromSeconds(5)), source.GetHealth().Reason);
        Assert.Equal(SensorHealthState.Healthy, source.GetHealth().State);
    }

    [Fact]
    public async Task Visibility_self_test_failure_degrades()
    {
        var source = Source(
            () => new ScriptedTrace([Start(1, 1)]),
            new EtwProcessSourceOptions { VisibilitySelfTest = true, SelfTestTimeout = TimeSpan.FromMilliseconds(300) },
            canary: _ => Task.FromResult(9999));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var e = source.ReadEventsAsync(cts.Token).GetAsyncEnumerator(cts.Token);
        Assert.True(await e.MoveNextAsync());
        Assert.True(SpinWait.SpinUntil(() => source.GetHealth().State == SensorHealthState.Degraded, TimeSpan.FromSeconds(5)));
        Assert.Contains("canary process 9999", source.GetHealth().Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cancellation_stops_session_and_reports_stopped()
    {
        var trace = new ScriptedTrace([]);
        var source = Source(() => trace);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        var started = DateTime.UtcNow;
        await foreach (var _ in source.ReadEventsAsync(cts.Token))
        {
        }

        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(10));
        Assert.True(trace.StopCalled);
        Assert.True(trace.Disposed);
        Assert.Equal(SensorHealthState.Stopped, source.GetHealth().State);
    }

    [Fact]
    public async Task Concurrent_reads_are_rejected()
    {
        var source = Source(() => new ScriptedTrace([Start(1, 1)]));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var first = source.ReadEventsAsync(cts.Token).GetAsyncEnumerator(cts.Token);
        Assert.True(await first.MoveNextAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await foreach (var _ in source.ReadEventsAsync(cts.Token))
            {
            }
        });
    }
}