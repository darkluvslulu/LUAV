using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

using LUAV.Domain.Intelligence;
using LUAV.Domain.Telemetry;
using LUAV.Intelligence;
using LUAV.Storage.Sqlite;
using LUAV.Tests.Unit.Fixtures;

namespace LUAV.Probe;

/// <summary>
/// <c>intel-scenarios [--report file.json]</c>: runs the deterministic M6 scenario set against the real intelligence engine,
/// SQLite store and M5 inspector, then measures ingest throughput, process-tree query latency and alert-write latency.
/// Synthetic fixtures: these numbers say nothing about real-world detection accuracy.
/// </summary>
internal static class IntelScenarioRunner
{
    public static async Task<int> RunAsync(string[] args)
    {
        string? report = null;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--report" && i + 1 < args.Length)
            {
                report = args[++i];
            }
        }

        var ct = CancellationToken.None;
        IReadOnlyList<ScenarioResult> results;
        using (var scenarios = new IntelScenarios())
        {
            results = await scenarios.RunAllAsync(ct).ConfigureAwait(false);
        }

        foreach (var r in results)
        {
            Console.WriteLine($"{(r.Passed ? "PASS" : "FAIL"),-4} {r.Name,-28} {r.Milliseconds,8:0.0} ms  expected [{string.Join(", ", r.Expected)}] actual [{string.Join(", ", r.Actual)}]");
            if (!r.Passed)
            {
                Console.WriteLine($"     {r.Detail}");
            }
        }

        var (eventsPerSecond, microsPerEvent) = Throughput(100_000);
        var treeMicros = TreeQuery();
        var writeMs = await AlertWritesAsync(200, ct).ConfigureAwait(false);
        using var self = Process.GetCurrentProcess();
        self.Refresh();
        var r2 = new IntelReport(
            IntelligenceCore.EngineVersion,
            [.. results.Select(r => new IntelScenarioReport(r.Name, r.Passed, r.Expected, r.Actual, r.Detail, Math.Round(r.Milliseconds, 2), r.FalsePositives, r.Missed))],
            results.Sum(r => r.FalsePositives),
            results.Sum(r => r.Missed),
            Math.Round(eventsPerSecond),
            Math.Round(microsPerEvent, 2),
            Math.Round(treeMicros, 2),
            Math.Round(writeMs, 3),
            Math.Round(self.PeakWorkingSet64 / 1048576.0, 1),
            Math.Round(self.TotalProcessorTime.TotalSeconds, 2));
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
            $"{results.Count(r => r.Passed)}/{results.Count} scenarios passed; false positives {r2.FalsePositives}; missed {r2.Missed}; {r2.EventsPerSecond:0} events/s; {r2.MicrosPerEvent} µs/event; tree query {r2.TreeQueryMicros} µs; alert write {r2.AlertWriteMs} ms; peak WS {r2.PeakWorkingSetMb} MB"));
        if (report is not null)
        {
            await File.WriteAllTextAsync(report, JsonSerializer.Serialize(r2, IntelJsonContext.Default.IntelReport), ct).ConfigureAwait(false);
        }

        return results.All(r => r.Passed) ? 0 : 1;
    }

    // Steady stream of ordinary activity (process starts, file writes, network) through sequencing, graph, file state and all rules.
    private static (double EventsPerSecond, double MicrosPerEvent) Throughput(int count)
    {
        var core = new IntelligenceCore();
        var f = new EventFactory(new DateTimeOffset(2026, 12, 16, 8, 0, 0, TimeSpan.Zero));
        var events = new List<SensorEvent>(count);
        for (var i = 0; events.Count < count; i++)
        {
            var pid = 1000 + (i % 500);
            events.Add(f.Wait(0.0005).Start(pid, (ulong)(10_000 + i), @"C:\Program Files\App\worker.exe"));
            events.Add(f.Wait(0.0005).File(pid, EventAction.FileWrite, $@"C:\Data\d{i % 40}\f{i % 2000}.dat"));
            events.Add(f.Wait(0.0005).Connect(pid, "192.0.2.10:443"));
            events.Add(f.Wait(0.0005).Stop(pid, (ulong)(10_000 + i)));
        }

        var sw = Stopwatch.StartNew();
        foreach (var e in events)
        {
            core.Ingest(e, e.Timestamp);
        }

        core.Tick(f.Clock.AddMinutes(1), flush: true);
        sw.Stop();
        return (core.Counters.Processed / sw.Elapsed.TotalSeconds, core.Counters.MeanMicrosPerEvent);
    }

    private static double TreeQuery()
    {
        var core = new IntelligenceCore();
        var f = new EventFactory(new DateTimeOffset(2026, 12, 16, 8, 0, 0, TimeSpan.Zero));
        core.Ingest(f.Start(1, 1, @"C:\Windows\explorer.exe"), f.Clock);
        for (var i = 2; i < 2_000; i++)
        {
            core.Ingest(f.Wait(0.001).Start(i, (ulong)i, @"C:\Program Files\App\child.exe", i - 1, (ulong)(i - 1)), f.Clock);
        }

        core.Tick(f.Clock.AddMinutes(1), flush: true);
        var sw = Stopwatch.StartNew();
        const int N = 200;
        var total = 0;
        for (var i = 0; i < N; i++)
        {
            total += core.Graph.Ancestors("1999#1999").Count + core.Graph.Descendants("1990#1990").Count;
        }

        sw.Stop();
        return total > 0 ? sw.Elapsed.TotalMicroseconds / N : double.NaN;
    }

    private static async Task<double> AlertWritesAsync(int count, CancellationToken ct)
    {
        var dir = Directory.CreateTempSubdirectory("luav-intel-bench-").FullName;
        try
        {
            var db = new LuavDatabase(Path.Combine(dir, "bench.db"));
            var init = await db.InitializeAsync(ct).ConfigureAwait(false);
            if (!init.IsSuccess)
            {
                return double.NaN;
            }

            var store = new SqliteIntelligenceStore(db);
            var core = new IntelligenceCore();
            var f = new EventFactory(new DateTimeOffset(2026, 12, 16, 8, 0, 0, TimeSpan.Zero));
            for (var i = 0; i < count; i++)
            {
                core.Ingest(f.Wait(1).Start(2 * i + 10, (ulong)(2 * i + 10), @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"), f.Clock);
                core.Ingest(f.Wait(0.1).Start(2 * i + 11, (ulong)(2 * i + 11), @"C:\Windows\System32\cmd.exe", 2 * i + 10, (ulong)(2 * i + 10)), f.Clock);
            }

            var changes = core.Tick(f.Clock.AddMinutes(1), flush: true).Alerts;
            var sw = Stopwatch.StartNew();
            foreach (var c in changes)
            {
                var saved = await store.SaveAlertAsync(c.Alert, c.Events, c.Processes, c.History, ct).ConfigureAwait(false);
                if (!saved.IsSuccess)
                {
                    return double.NaN;
                }
            }

            sw.Stop();
            return changes.Count == 0 ? double.NaN : sw.Elapsed.TotalMilliseconds / changes.Count;
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            Directory.Delete(dir, recursive: true);
        }
    }
}

internal sealed record IntelScenarioReport(string Name, bool Passed, IReadOnlyList<string> Expected, IReadOnlyList<string> Actual, string Detail, double Milliseconds, int FalsePositives, int Missed);

internal sealed record IntelReport(
    string EngineVersion, IReadOnlyList<IntelScenarioReport> Scenarios, int FalsePositives, int Missed,
    double EventsPerSecond, double MicrosPerEvent, double TreeQueryMicros, double AlertWriteMs, double PeakWorkingSetMb, double CpuSeconds);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true)]
[JsonSerializable(typeof(IntelReport))]
internal sealed partial class IntelJsonContext : JsonSerializerContext;