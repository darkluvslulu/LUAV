using LUAV.Core.Lineage;
using LUAV.Domain.Telemetry;

namespace LUAV.Tests.Unit;

public sealed class ProcessLineageTrackerTests
{
    private static readonly DateTimeOffset T0 = TestEvents.T0;

    private static ProcessEvent Start(int pid, int? ppid, string image, int sec) => TestEvents.Start(pid, ppid, image, sec);

    private static ProcessEvent Stop(int pid, int sec) => TestEvents.Stop(pid, sec);

    [Fact]
    public void Builds_ancestry_chain()
    {
        var t = new ProcessLineageTracker();
        t.Apply(Start(10, 4, "explorer.exe", 0));
        t.Apply(Start(20, 10, "winword.exe", 1));
        t.Apply(Start(30, 20, "powershell.exe", 2));

        var chain = t.GetAncestry(30).Select(n => n.Image!).ToArray();
        Assert.Equal(["powershell.exe", "winword.exe", "explorer.exe"], chain);
    }

    [Fact]
    public void Exited_parent_is_still_in_child_ancestry()
    {
        var t = new ProcessLineageTracker();
        t.Apply(Start(10, null, "a.exe", 0));
        t.Apply(Start(20, 10, "b.exe", 1));
        t.Apply(Stop(10, 2));

        var chain = t.GetAncestry(20);
        Assert.Equal(2, chain.Count);
        Assert.Equal(T0.AddSeconds(2), chain[1].ExitedAt);
        Assert.Null(t.GetLive(10));
    }

    [Fact]
    public void Pid_reuse_does_not_rewrite_existing_lineage()
    {
        var t = new ProcessLineageTracker();
        t.Apply(Start(10, null, "real-parent.exe", 0));
        t.Apply(Start(20, 10, "child.exe", 1));
        t.Apply(Stop(10, 2));
        t.Apply(Start(10, null, "unrelated.exe", 3));

        Assert.Equal("real-parent.exe", t.GetAncestry(20)[1].Image);
    }

    [Fact]
    public void Parent_started_after_child_is_not_linked()
    {
        var t = new ProcessLineageTracker();
        t.Apply(Start(10, null, "later.exe", 5));
        t.Apply(Start(20, 10, "child.exe", 1));

        var child = Assert.Single(t.GetAncestry(20));
        Assert.Null(child.Parent);
        Assert.Equal(10, child.ParentProcessId);
    }

    [Fact]
    public void Live_set_is_bounded_and_evictions_counted()
    {
        var t = new ProcessLineageTracker(maxLive: 3, maxExited: 0);
        for (var i = 1; i <= 5; i++)
        {
            t.Apply(Start(i, null, $"{i}.exe", i));
        }

        Assert.Equal(3, t.LiveCount);
        Assert.Equal(2, t.EvictedLive);
        Assert.Null(t.GetLive(1));
        Assert.NotNull(t.GetLive(5));
    }

    [Fact]
    public void Non_process_events_are_ignored()
    {
        var t = new ProcessLineageTracker();
        t.Apply(new FileEvent
        {
            EventId = Guid.CreateVersion7(),
            SourceId = "test",
            Sequence = 1,
            Timestamp = T0,
            ReceivedAt = T0,
            Action = EventAction.FileCreate,
            Process = new ProcessIdentity(1, null),
            Path = "x",
        });
        Assert.Equal(0, t.LiveCount);
    }
}
public sealed class LineagePidReuseTests
{
    private static readonly DateTimeOffset T = TestEvents.T0;

    private static ProcessEvent Start(int pid, ulong seq, int? ppid, ulong? pseq, int sec) => TestEvents.Start(pid, ppid, $"p{pid}-{seq}.exe", sec) with
    {
        Process = new ProcessIdentity(pid, T.AddSeconds(sec), seq),
        Parent = ppid is { } p ? new ProcessIdentity(p, null, pseq) : null,
    };

    private static ProcessEvent Stop(int pid, ulong seq, int sec) => TestEvents.Stop(pid, sec) with { Process = new ProcessIdentity(pid, null, seq) };

    [Fact]
    public void Child_does_not_attach_to_a_reused_parent_pid()
    {
        var t = new ProcessLineageTracker();
        t.Apply(Start(100, seq: 1, ppid: null, pseq: null, sec: 0)); // original parent, seq 1
        t.Apply(Start(100, seq: 2, ppid: null, pseq: null, sec: 5)); // PID 100 reused (stop missed)
        t.Apply(Start(200, seq: 3, ppid: 100, pseq: 1, sec: 6));    // child of the ORIGINAL instance

        var child = t.GetLive(200)!;
        Assert.Null(child.Parent);                // not attached to the impostor
        Assert.Equal(100, child.ParentProcessId);  // the reported PID is still recorded
    }

    [Fact]
    public void Child_attaches_when_parent_identity_matches()
    {
        var t = new ProcessLineageTracker();
        t.Apply(Start(100, seq: 2, ppid: null, pseq: null, sec: 0));
        t.Apply(Start(200, seq: 3, ppid: 100, pseq: 2, sec: 1));
        Assert.Equal("p100-2.exe", t.GetLive(200)!.Parent!.Image);
    }

    [Fact]
    public void Stale_stop_of_an_earlier_instance_does_not_remove_the_current_one()
    {
        var t = new ProcessLineageTracker();
        t.Apply(Start(100, seq: 2, ppid: null, pseq: null, sec: 0));
        t.Apply(Stop(100, seq: 1, sec: 1)); // stop for an older instance with the same PID
        Assert.NotNull(t.GetLive(100));
        t.Apply(Stop(100, seq: 2, sec: 2));
        Assert.Null(t.GetLive(100));
    }

    [Fact]
    public void Identity_is_kept_on_the_node()
    {
        var t = new ProcessLineageTracker();
        t.Apply(Start(7, seq: 9, ppid: null, pseq: null, sec: 0));
        Assert.Equal(9UL, t.GetLive(7)!.Identity.SequenceNumber);
    }
}