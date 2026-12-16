// Developer probe: streams real process events from the Kernel-Process ETW source, prints health and,
// optionally, stress-tests it with controlled processes and writes a JSON measurement report.
// Usage (elevated for real events):
//   dotnet run -c Release --project tools/LUAV.Probe -- [seconds] [--stress N] [--quiet] [--report file.json]
//   ... -- [seconds] --sensors all|process,image,file,registry,network [--exercise] [--quiet] [--report file.json]
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;

using LUAV.Core.Lineage;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers.Etw;
using LUAV.Windows.Paths;

if (args is ["intel-scenarios", ..])
{
    Environment.ExitCode = await LUAV.Probe.IntelScenarioRunner.RunAsync(args[1..]);
    return;
}

if (args is ["inspect-fixtures", ..])
{
    Environment.ExitCode = await LUAV.Probe.InspectionFixtures.RunAsync(args[1..]);
    return;
}

var seconds = 15;
var stress = 0;
var noFlush = false;
var flushMs = 50;
var dump = false;
var dumpProvider = "process";
var quiet = false;
string? reportPath = null;
string[]? sensorIds = null;
var exercise = false;
for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--stress":
            stress = int.Parse(args[++i], CultureInfo.InvariantCulture);
            break;
        case "--flush-ms":
            flushMs = int.Parse(args[++i], CultureInfo.InvariantCulture);
            break;
        case "--no-flush":
            noFlush = true;
            break;
        case "--dump-payload":
            dump = true;
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal) && !int.TryParse(args[i + 1], CultureInfo.InvariantCulture, out _))
            {
                dumpProvider = args[++i];
            }

            break;
        case "--quiet":
            quiet = true;
            break;
        case "--sensors":
            sensorIds = args[++i] == "all" ? MultiSensor.AllIds : args[i].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            break;
        case "--exercise":
            exercise = true;
            break;
        case "--report":
            reportPath = Path.GetFullPath(args[++i]);
            break;
        default:
            seconds = int.Parse(args[i], CultureInfo.InvariantCulture);
            break;
    }
}

if (dump)
{
    PayloadDump.Run(seconds, dumpProvider);
    return;
}

if (sensorIds is not null)
{
    await MultiSensor.RunAsync(sensorIds, seconds, quiet, exercise, reportPath);
    return;
}

using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
var source = new EtwProcessEventSource(new EtwProcessSourceOptions { SessionName = "LUAV-Probe-Process", FlushInterval = noFlush ? null : TimeSpan.FromMilliseconds(flushMs) }, paths: new DevicePathConverter());
Console.WriteLine($"Flush interval: {(noFlush ? "none (ETW default batching)" : $"{flushMs} ms")}");
var lineage = new ProcessLineageTracker();
var starts = new ConcurrentDictionary<int, ConcurrentBag<ProcessEvent>>(); // PIDs are reused: keep every instance
var stops = new ConcurrentDictionary<int, ProcessEvent>();
var enrichment = new ConcurrentDictionary<EnrichmentStatus, int>();
long lastSeq = 0, gaps = 0, events = 0;

Console.WriteLine($"Capability: {source.EvaluateCapability()}");
Console.WriteLine($"Listening for {seconds}s{(stress > 0 ? $", stress {stress} controlled processes" : string.Empty)}...");

var self = Process.GetCurrentProcess();
var samples = new List<(double Cpu, long Private, int Queue)>();
var sampler = Task.Run(async () =>
{
    var lastCpu = self.TotalProcessorTime;
    var sw = Stopwatch.StartNew();
    var lastWall = sw.Elapsed;
    while (!cts.IsCancellationRequested)
    {
        await Task.Delay(500).ConfigureAwait(false);
        self.Refresh();
        var cpu = self.TotalProcessorTime;
        var wall = sw.Elapsed;
        var pct = (cpu - lastCpu).TotalMilliseconds / (wall - lastWall).TotalMilliseconds / Environment.ProcessorCount * 100;
        (lastCpu, lastWall) = (cpu, wall);
        lock (samples)
        {
            samples.Add((pct, self.PrivateMemorySize64, source.GetHealth().Metrics.QueueDepth));
        }
    }
});

var spawned = new List<(int Pid, DateTimeOffset Start)>();
double? spawnSeconds = null;
var stressTask = stress <= 0 ? Task.CompletedTask : Task.Run(async () =>
{
    // Wait for the sensor to be running, then start N harmless, short-lived processes as fast as possible.
    while (source.GetHealth().State is not SensorHealthState.Healthy and not SensorHealthState.Degraded && !cts.IsCancellationRequested)
    {
        await Task.Delay(100).ConfigureAwait(false);
    }

    var sw = Stopwatch.StartNew();
    for (var i = 0; i < stress && !cts.IsCancellationRequested; i++)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe")) { UseShellExecute = false, CreateNoWindow = true };
        psi.ArgumentList.Add("/d");
        psi.ArgumentList.Add("/c");
        psi.ArgumentList.Add("exit 0");
        using var p = Process.Start(psi)!;
        lock (spawned)
        {
            spawned.Add((p.Id, new DateTimeOffset(p.StartTime.ToUniversalTime(), TimeSpan.Zero)));
        }
    }

    spawnSeconds = sw.Elapsed.TotalSeconds;
});

try
{
    await foreach (var e in source.ReadEventsAsync(cts.Token))
    {
        events++;
        gaps += e.Sequence - lastSeq - 1;
        lastSeq = e.Sequence;
        lineage.Apply(e);
        if (e is not ProcessEvent pe || pe.Process is not { } p)
        {
            continue;
        }

        if (e.Action == EventAction.ProcessStart)
        {
            starts.GetOrAdd(p.ProcessId, _ => []).Add(pe);
            enrichment.AddOrUpdate(pe.Enrichment, 1, (_, n) => n + 1);
        }
        else
        {
            stops[p.ProcessId] = pe;
        }

        if (quiet)
        {
            continue;
        }

        Console.WriteLine($"{e.Timestamp:HH:mm:ss.fff} #{e.Sequence} {e.Action,-12} pid={p.ProcessId} seq={p.SequenceNumber} ppid={pe.Parent?.ProcessId} session={pe.SessionId} {pe.ImagePath}");
        if (e.Action == EventAction.ProcessStart)
        {
            var chain = lineage.GetAncestry(p.ProcessId).Skip(1).Select(n => Path.GetFileName(n.Image) ?? n.ProcessId.ToString(CultureInfo.InvariantCulture));
            var cmd = pe.CommandLine is { Length: > 120 } c ? c[..120] + "…" : pe.CommandLine;
            Console.WriteLine($"    {pe.Enrichment} user={pe.UserSid} cmd={cmd}");
            Console.WriteLine($"    lineage: {string.Join(" <- ", chain)}");
        }
    }
}
catch (OperationCanceledException)
{
}

await cts.CancelAsync();
await Task.WhenAll(sampler, stressTask).ConfigureAwait(false);
var h = source.GetHealth();
var m = h.Metrics;
Console.WriteLine();
Console.WriteLine($"Health: {h.State} — {h.Reason ?? "no issues"}");
Console.WriteLine($"Events: received={m.Received} delivered={m.Delivered} dropped={m.Dropped} rejected={m.Rejected} etwLost={m.Lost?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} seqGaps={gaps} recoveries={m.RecoveryAttempts}");
Console.WriteLine($"Latency: ingest mean={m.MeanIngestLatencyMs} ms max={m.MaxIngestLatencyMs} ms; processing mean={m.MeanNormalizeMicros} µs/event");
Console.WriteLine($"Enrichment: {string.Join(", ", enrichment.OrderBy(k => k.Key).Select(k => $"{k.Key}={k.Value}"))}");

object? stressResult = null;
if (stress > 0)
{
    var observedStart = spawned.Count(s => starts.TryGetValue(s.Pid, out var bag) && bag.Any(e => e.Process!.Value.StartTime is { } t && (t - s.Start).Duration() <= TimeSpan.FromMilliseconds(1)));
    var reusedPids = starts.Count(kv => kv.Value.Count > 1);
    var observedStop = spawned.Count(s => stops.ContainsKey(s.Pid));
    stressResult = new { spawned = spawned.Count, reusedPidsObserved = reusedPids, spawnSeconds, spawnRatePerSecond = spawnSeconds is > 0 ? Math.Round(spawned.Count / spawnSeconds.Value, 1) : (double?)null, observedStart, observedStop };
    Console.WriteLine($"Stress: spawned={spawned.Count} in {spawnSeconds:F2}s; start observed (identity-matched)={observedStart}; stop observed={observedStop}; PIDs reused during run={reusedPids}");
}

List<(double Cpu, long Private, int Queue)> snap;
lock (samples)
{
    snap = [.. samples];
}

var perf = snap.Count == 0 ? null : new
{
    samples = snap.Count,
    avgCpuPercent = Math.Round(snap.Average(s => s.Cpu), 3),
    peakCpuPercent = Math.Round(snap.Max(s => s.Cpu), 3),
    peakPrivateMb = Math.Round(snap.Max(s => s.Private) / 1048576.0, 1),
    peakQueueDepth = snap.Max(s => s.Queue),
};
if (perf is not null)
{
    Console.WriteLine($"Probe process: avg CPU {perf.avgCpuPercent}% (all cores), peak {perf.peakCpuPercent}%, peak private {perf.peakPrivateMb} MB, peak queue depth {perf.peakQueueDepth}/{m.QueueCapacity}");
}

if (reportPath is not null)
{
    var report = new
    {
        generatedAt = DateTimeOffset.UtcNow,
        os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
        flushIntervalMs = noFlush ? (int?)null : flushMs,
        processorCount = Environment.ProcessorCount,
        seconds,
        health = new { state = h.State.ToString(), h.Reason },
        metrics = m,
        events,
        sequenceGaps = gaps,
        enrichment = enrichment.ToDictionary(k => k.Key.ToString(), k => k.Value),
        stress = stressResult,
        probeProcess = perf,
    };
    Directory.CreateDirectory(Path.GetDirectoryName(reportPath)!);
    await File.WriteAllTextAsync(reportPath, JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
    Console.WriteLine($"Report: {reportPath}");
}