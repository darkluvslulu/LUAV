using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading.Channels;

using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers.Etw;
using LUAV.Windows.Paths;

using Microsoft.Win32;

/// <summary>
/// Runs several sensors at once, optionally performs harmless controlled actions (temp file, volatile registry key,
/// loopback TCP connection, short-lived cmd.exe) and reports which of them each sensor observed. Also measures
/// start-to-healthy time, clean stop time and the probe process's resource use. Output feeds LUAV Foundry.
/// </summary>
internal static class MultiSensor
{
    public static readonly string[] AllIds = ["process", "image", "file", "registry", "network"];

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static async Task<int> RunAsync(IReadOnlyList<string> ids, int seconds, bool quiet, bool exercise, string? reportPath)
    {
        var paths = new DevicePathConverter();
        var sources = ids.Select(id => Create(id, paths)).ToList();
        Console.WriteLine($"Elevated: {Environment.IsPrivilegedProcess}");
        foreach (var s in sources)
        {
            Console.WriteLine($"Capability {s.SourceId}: {s.EvaluateCapability()}");
        }

        var all = Channel.CreateUnbounded<SensorEvent>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        var started = Stopwatch.StartNew();
        var healthyAt = new Dictionary<string, double?>();
        var readers = sources.Select(s => Task.Run(async () =>
        {
            try
            {
                await foreach (var e in s.ReadEventsAsync(cts.Token))
                {
                    await all.Writer.WriteAsync(e).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
            }
        })).ToList();
        var stopWatches = new Dictionary<string, double>();
        var completion = Task.WhenAll(readers).ContinueWith(_ => all.Writer.TryComplete(), TaskScheduler.Default);

        var observed = new List<SensorEvent>();
        var counts = new Dictionary<string, Dictionary<EventAction, long>>();
        var consumer = Task.Run(async () =>
        {
            await foreach (var e in all.Reader.ReadAllAsync())
            {
                lock (observed)
                {
                    observed.Add(e);
                    if (observed.Count > 200_000)
                    {
                        observed.RemoveRange(0, 100_000); // bounded; exercise matching happens within seconds
                    }

                    var c = counts.TryGetValue(e.SourceId, out var d) ? d : counts[e.SourceId] = [];
                    c[e.Action] = c.GetValueOrDefault(e.Action) + 1;
                }

                if (!quiet)
                {
                    Console.WriteLine(Describe(e));
                }
            }
        });

        // Wait for each available sensor to report running.
        var deadline = DateTime.UtcNow.AddSeconds(Math.Min(15, seconds));
        while (DateTime.UtcNow < deadline && sources.Any(s => !healthyAt.ContainsKey(s.SourceId)))
        {
            foreach (var s in sources.Where(s => !healthyAt.ContainsKey(s.SourceId)))
            {
                var st = s.GetHealth().State;
                if (st is SensorHealthState.Healthy or SensorHealthState.Degraded)
                {
                    healthyAt[s.SourceId] = Math.Round(started.Elapsed.TotalMilliseconds, 1);
                }
                else if (st is SensorHealthState.Unavailable or SensorHealthState.Failed)
                {
                    healthyAt[s.SourceId] = null;
                }
            }

            await Task.Delay(50).ConfigureAwait(false);
        }

        var self = Process.GetCurrentProcess();
        var samples = new List<(double Cpu, long Private)>();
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
                samples.Add(((cpu - lastCpu).TotalMilliseconds / (wall - lastWall).TotalMilliseconds / Environment.ProcessorCount * 100, self.PrivateMemorySize64));
                (lastCpu, lastWall) = (cpu, wall);
            }
        });

        List<ExerciseCheck>? checks = null;
        if (exercise && healthyAt.Values.Any(v => v is not null))
        {
            var plan = await ExerciseAsync().ConfigureAwait(false);
            await Task.Delay(TimeSpan.FromSeconds(3)).ConfigureAwait(false); // ETW delivery delay
            List<SensorEvent> snap;
            lock (observed)
            {
                snap = [.. observed];
            }

            checks = plan.Evaluate(snap, sources.Select(s => s.SourceId).ToHashSet());
        }

        try
        {
            await Task.Delay(Timeout.Infinite, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        var stopTimer = Stopwatch.StartNew();
        await completion.ConfigureAwait(false);
        var stopMs = Math.Round(stopTimer.Elapsed.TotalMilliseconds, 1);
        await consumer.ConfigureAwait(false);
        await sampler.ConfigureAwait(false);

        Console.WriteLine();
        var sensors = new List<object>();
        foreach (var s in sources)
        {
            var h = s.GetHealth();
            var m = h.Metrics;
            var byAction = counts.GetValueOrDefault(s.SourceId)?.ToDictionary(k => k.Key.ToString(), k => k.Value) ?? [];
            Console.WriteLine($"{s.SourceId,-20} {h.State,-11} delivered={m.Delivered} dropped={m.Dropped} lost={m.Lost?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} rejected={m.Rejected} filtered={m.Filtered} rate={m.EventsPerSecond}/s ingest={m.MeanIngestLatencyMs}ms norm={m.MeanNormalizeMicros}µs");
            Console.WriteLine($"{string.Empty,-20} {h.Reason}");
            sensors.Add(new
            {
                id = s.SourceId,
                capability = s.EvaluateCapability().Availability.ToString(),
                started = healthyAt.GetValueOrDefault(s.SourceId) is not null,
                msToRunning = healthyAt.GetValueOrDefault(s.SourceId),
                finalState = h.State.ToString(),
                reason = h.Reason,
                metrics = m,
                actions = byAction,
            });
        }

        if (checks is not null)
        {
            Console.WriteLine();
            foreach (var c in checks)
            {
                Console.WriteLine($"{(c.Observed ? "SEEN   " : c.Applicable ? "MISSED " : "n/a    ")} {c.Sensor,-20} {c.Name}{(c.Evidence is null ? string.Empty : "  ← " + c.Evidence)}");
            }
        }

        var perf = samples.Count == 0 ? null : new
        {
            samples = samples.Count,
            avgCpuPercent = Math.Round(samples.Average(x => x.Cpu), 3),
            peakCpuPercent = Math.Round(samples.Max(x => x.Cpu), 3),
            peakPrivateMb = Math.Round(samples.Max(x => x.Private) / 1048576.0, 1),
        };
        Console.WriteLine($"Clean stop of all sensors: {stopMs} ms; probe process avg CPU {perf?.avgCpuPercent}% peak private {perf?.peakPrivateMb} MB");

        if (reportPath is not null)
        {
            var report = new
            {
                schema = "luav.probe.sensors/1",
                generatedAt = DateTimeOffset.UtcNow,
                os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
                elevated = Environment.IsPrivilegedProcess,
                processorCount = Environment.ProcessorCount,
                seconds,
                stopMs,
                sensors,
                exercise = checks,
                probeProcess = perf,
            };
            Directory.CreateDirectory(Path.GetDirectoryName(reportPath)!);
            await File.WriteAllTextAsync(reportPath, JsonSerializer.Serialize(report, Json)).ConfigureAwait(false);
            Console.WriteLine($"Report: {reportPath}");
        }

        return 0;
    }

    private static IEventSource Create(string id, DevicePathConverter paths) => id switch
    {
        "process" => new EtwProcessEventSource(new EtwProcessSourceOptions { SessionName = "LUAV-Probe-Process" }, paths: paths),
        "image" => new EtwImageLoadEventSource(new EtwImageLoadSourceOptions { SessionName = "LUAV-Probe-Image" }, paths: paths),
        "file" => new EtwFileEventSource(new EtwFileSourceOptions { SessionName = "LUAV-Probe-File" }, paths: paths),
        "registry" => new EtwRegistryEventSource(new EtwRegistrySourceOptions { SessionName = "LUAV-Probe-Registry" }),
        "network" => new EtwNetworkEventSource(new EtwNetworkSourceOptions { SessionName = "LUAV-Probe-Network" }),
        _ => throw new ArgumentException($"Unknown sensor '{id}'. Known: {string.Join(", ", AllIds)}"),
    };

    private static string Describe(SensorEvent e) => e switch
    {
        ProcessEvent p => $"{e.Timestamp:HH:mm:ss.fff} {e.Action,-17} pid={p.Process?.ProcessId} ppid={p.Parent?.ProcessId} {p.ImagePath}",
        ImageLoadEvent i => $"{e.Timestamp:HH:mm:ss.fff} {e.Action,-17} pid={i.Process?.ProcessId} {i.Path}",
        FileEvent f => $"{e.Timestamp:HH:mm:ss.fff} {e.Action,-17} pid={f.Process?.ProcessId} {f.Path}{(f.NewPath is null ? string.Empty : " -> " + f.NewPath)}",
        RegistryEvent r => $"{e.Timestamp:HH:mm:ss.fff} {e.Action,-17} pid={r.Process?.ProcessId} {r.KeyPath}{(r.ValueName is null ? string.Empty : " [" + r.ValueName + "]")}",
        NetworkEvent n => $"{e.Timestamp:HH:mm:ss.fff} {e.Action,-17} pid={n.Process?.ProcessId} local={n.Local} remote={n.Remote}",
        _ => $"{e.Timestamp:HH:mm:ss.fff} {e.Action}",
    };

    private static async Task<ExercisePlan> ExerciseAsync()
    {
        var pid = Environment.ProcessId;
        var marker = "luav-probe-" + Guid.NewGuid().ToString("N")[..12];
        var dir = Path.GetTempPath();
        var file = Path.Combine(dir, marker + ".tmp");
        var renamed = Path.Combine(dir, marker + "-renamed.tmp");
        await File.WriteAllTextAsync(file, "LUAV probe").ConfigureAwait(false);
        await using (var fs = new FileStream(file, FileMode.Append, FileAccess.Write))
        {
            await fs.WriteAsync("more"u8.ToArray()).ConfigureAwait(false);
        }

        File.Move(file, renamed);
        File.Delete(renamed);

        var keyName = marker.ToUpperInvariant();
        using (var key = Registry.CurrentUser.CreateSubKey(@"Software\" + keyName, writable: true, RegistryOptions.Volatile))
        {
            key.SetValue("probe", 1, RegistryValueKind.DWord);
            key.DeleteValue("probe");
        }

        Registry.CurrentUser.DeleteSubKey(@"Software\" + keyName);

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start(1);
        int listenPort, clientPort;
        try
        {
            listenPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var client = new TcpClient(AddressFamily.InterNetwork);
            var accept = listener.AcceptTcpClientAsync();
            await client.ConnectAsync(IPAddress.Loopback, listenPort).ConfigureAwait(false);
            using var server = await accept.ConfigureAwait(false);
            clientPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
        }
        finally
        {
            listener.Stop();
        }

        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe")) { UseShellExecute = false, CreateNoWindow = true };
        psi.ArgumentList.Add("/d");
        psi.ArgumentList.Add("/c");
        psi.ArgumentList.Add("exit 0");
        using var proc = Process.Start(psi)!;
        var canary = proc.Id;
        await proc.WaitForExitAsync().ConfigureAwait(false);
        return new ExercisePlan(pid, file, renamed, keyName, listenPort, clientPort, canary);
    }

    private sealed record ExercisePlan(int Pid, string File, string Renamed, string KeyName, int ListenPort, int ClientPort, int CanaryPid)
    {
        public List<ExerciseCheck> Evaluate(List<SensorEvent> events, HashSet<string> running)
        {
            static bool Same(string? a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
            var checks = new List<ExerciseCheck>();

            void Add(string sensor, string name, Func<SensorEvent, bool> match, Func<SensorEvent, string> evidence)
            {
                var hit = events.FirstOrDefault(match);
                checks.Add(new ExerciseCheck(sensor, name, running.Contains(sensor), hit is not null, hit is null ? null : evidence(hit)));
            }

            Add(EtwProcessEventSource.Id, "canary cmd.exe start", e => e is ProcessEvent { Action: EventAction.ProcessStart } p && p.Process?.ProcessId == CanaryPid, e => ((ProcessEvent)e).ImagePath ?? "?");
            Add(EtwProcessEventSource.Id, "canary cmd.exe stop", e => e is ProcessEvent { Action: EventAction.ProcessStop } p && p.Process?.ProcessId == CanaryPid, _ => "stop");
            Add(EtwImageLoadEventSource.Id, "image load in canary", e => e is ImageLoadEvent i && i.Process?.ProcessId == CanaryPid, e => ((ImageLoadEvent)e).Path);
            Add(EtwFileEventSource.Id, "temp file created", e => e is FileEvent { Action: EventAction.FileCreate } f && Same(f.Path, File), e => $"pid={e.Process?.ProcessId} {((FileEvent)e).Path}");
            Add(EtwFileEventSource.Id, "temp file written", e => e is FileEvent { Action: EventAction.FileWrite } f && Same(f.Path, File), e => $"pid={e.Process?.ProcessId} {((FileEvent)e).Path}");
            Add(EtwFileEventSource.Id, "temp file renamed", e => e is FileEvent { Action: EventAction.FileRename } f && (Same(f.Path, File) || Same(f.Path, Renamed)), e => $"path={((FileEvent)e).Path} newPath={((FileEvent)e).NewPath}");
            Add(EtwFileEventSource.Id, "temp file deleted", e => e is FileEvent { Action: EventAction.FileDelete } f && (Same(f.Path, Renamed) || Same(f.Path, File)), e => ((FileEvent)e).Path);
            Add(EtwRegistryEventSource.Id, "volatile key created", e => e is RegistryEvent { Action: EventAction.RegistryCreateKey } r && r.KeyPath.EndsWith(KeyName, StringComparison.OrdinalIgnoreCase), e => ((RegistryEvent)e).KeyPath);
            Add(EtwRegistryEventSource.Id, "value set", e => e is RegistryEvent { Action: EventAction.RegistrySetValue } r && r.KeyPath.EndsWith(KeyName, StringComparison.OrdinalIgnoreCase), e => $"{((RegistryEvent)e).KeyPath} [{((RegistryEvent)e).ValueName}]");
            Add(EtwRegistryEventSource.Id, "value deleted", e => e is RegistryEvent { Action: EventAction.RegistryDelete, ValueName: not null } r && r.KeyPath.EndsWith(KeyName, StringComparison.OrdinalIgnoreCase), e => $"[{((RegistryEvent)e).ValueName}]");
            Add(EtwRegistryEventSource.Id, "key deleted", e => e is RegistryEvent { Action: EventAction.RegistryDelete, ValueName: null } r && r.KeyPath.EndsWith(KeyName, StringComparison.OrdinalIgnoreCase), e => ((RegistryEvent)e).KeyPath);
            Add(EtwNetworkEventSource.Id, "loopback connect", e => e is NetworkEvent { Action: EventAction.NetworkConnect } n && Ports(n), e => $"pid={e.Process?.ProcessId} local={((NetworkEvent)e).Local} remote={((NetworkEvent)e).Remote} (client {ClientPort}, listener {ListenPort}, probe pid {Pid})");
            Add(EtwNetworkEventSource.Id, "loopback accept", e => e is NetworkEvent { Action: EventAction.NetworkAccept } n && Ports(n), e => $"pid={e.Process?.ProcessId} local={((NetworkEvent)e).Local} remote={((NetworkEvent)e).Remote} (client {ClientPort}, listener {ListenPort})");
            return checks;
        }

        private bool Ports(NetworkEvent n) =>
            (n.Local.Port == ClientPort && n.Remote.Port == ListenPort) || (n.Local.Port == ListenPort && n.Remote.Port == ClientPort);
    }

    private sealed record ExerciseCheck(string Sensor, string Name, bool Applicable, bool Observed, string? Evidence);
}