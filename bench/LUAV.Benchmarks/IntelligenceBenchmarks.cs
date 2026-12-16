using BenchmarkDotNet.Attributes;

using LUAV.Domain.Telemetry;
using LUAV.Intelligence;
using LUAV.Tests.Unit.Fixtures;

namespace LUAV.Benchmarks;

/// <summary>M6 intelligence costs: ingest-to-rules throughput on ordinary activity, lineage queries and a suspicious pair.</summary>
[MemoryDiagnoser]
[ShortRunJob]
public class IntelligenceBenchmarks
{
    private SensorEvent[] _batch = [];
    private SensorEvent[] _suspicious = [];
    private IntelligenceCore _tree = null!;
    private DateTimeOffset _end;

    [GlobalSetup]
    public void Setup()
    {
        var f = new EventFactory(new DateTimeOffset(2026, 12, 16, 8, 0, 0, TimeSpan.Zero));
        var list = new List<SensorEvent>();
        for (var i = 0; i < 250; i++)
        {
            var pid = 1000 + i;
            list.Add(f.Wait(0.001).Start(pid, (ulong)(10_000 + i), @"C:\Program Files\App\worker.exe"));
            list.Add(f.Wait(0.001).File(pid, EventAction.FileWrite, $@"C:\Data\d{i % 40}\f{i}.dat"));
            list.Add(f.Wait(0.001).Connect(pid, "192.0.2.10:443"));
            list.Add(f.Wait(0.001).Stop(pid, (ulong)(10_000 + i)));
        }

        _batch = [.. list];
        _end = f.Clock.AddMinutes(1);
        _suspicious =
        [
            f.Start(5, 5, @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"),
            f.Wait(0.1).Start(6, 6, @"C:\Windows\System32\cmd.exe", 5, 5, "cmd.exe /c whoami"),
        ];

        _tree = new IntelligenceCore();
        var g = new EventFactory(new DateTimeOffset(2026, 12, 16, 8, 0, 0, TimeSpan.Zero));
        _tree.Ingest(g.Start(1, 1, @"C:\Windows\explorer.exe"), g.Clock);
        for (var i = 2; i < 500; i++)
        {
            _tree.Ingest(g.Wait(0.001).Start(i, (ulong)i, @"C:\Program Files\App\child.exe", i - 1, (ulong)(i - 1)), g.Clock);
        }

        _tree.Tick(g.Clock.AddMinutes(1), flush: true);
    }

    /// <summary>1,000 ordinary events through sequencing, graph, file state and every rule.</summary>
    [Benchmark]
    public long Ingest1000()
    {
        var core = new IntelligenceCore();
        foreach (var e in _batch)
        {
            core.Ingest(e, e.Timestamp);
        }

        return core.Tick(_end, flush: true).Processed;
    }

    /// <summary>A two-event suspicious lineage pair from ingest to alert.</summary>
    [Benchmark]
    public int SuspiciousPairToAlert()
    {
        var core = new IntelligenceCore();
        foreach (var e in _suspicious)
        {
            core.Ingest(e, e.Timestamp);
        }

        return core.Tick(_end, flush: true).Alerts.Count;
    }

    /// <summary>Ancestors of the deepest node in a 500-deep chain (the walk is capped at 32 levels by design).</summary>
    [Benchmark]
    public int AncestorsCapped32() => _tree.Graph.Ancestors("499#499").Count;
}