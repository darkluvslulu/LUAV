// Developer probe: streams real process events from the ETW source and prints sensor health.
// Usage (elevated for real events): dotnet run --project tools/LUAV.Probe -- [seconds]
using System.Globalization;
using LUAV.Core.Lineage;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Providers.Etw;
using LUAV.Sensor.Providers.Paths;

var seconds = args.Length > 0 ? int.Parse(args[0], CultureInfo.InvariantCulture) : 15;
using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
var source = new EtwProcessEventSource(paths: new DevicePathConverter());
var lineage = new ProcessLineageTracker();
long lastSeq = 0, gaps = 0;

Console.WriteLine($"Capability: {source.EvaluateCapability()}");
Console.WriteLine($"Listening for {seconds}s...");
try
{
    await foreach (var e in source.ReadEventsAsync(cts.Token))
    {
        gaps += e.Sequence - lastSeq - 1;
        lastSeq = e.Sequence;
        lineage.Apply(e);
        if (e is not ProcessEvent pe)
        {
            continue;
        }

        Console.WriteLine($"{e.Timestamp:HH:mm:ss.fff} #{e.Sequence} {e.Action,-12} pid={pe.Process?.ProcessId} ppid={pe.Parent?.ProcessId} {pe.ImagePath}");
        if (e.Action == EventAction.ProcessStart && pe.Process is { } p)
        {
            var chain = lineage.GetAncestry(p.ProcessId).Skip(1)
                .Select(n => Path.GetFileName(n.Image) ?? n.ProcessId.ToString(CultureInfo.InvariantCulture));
            Console.WriteLine($"    lineage: {string.Join(" <- ", chain)}");
        }
    }
}
catch (OperationCanceledException)
{
}

var h = source.GetHealth();
Console.WriteLine($"Health: {h.State} events={h.EventCount} dropped={h.DroppedEvents} etwLost={h.LostEvents?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} seqGaps={gaps} reason={h.Reason ?? "-"}");
