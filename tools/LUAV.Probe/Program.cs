// Developer probe: streams real process events from the ETW source and prints sensor health.
// Usage (elevated for real events): dotnet run --project tools/LUAV.Probe -- [seconds]
using System.Globalization;
using LUAV.Sensor.Providers.Etw;

var seconds = args.Length > 0 ? int.Parse(args[0], CultureInfo.InvariantCulture) : 15;
using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
var source = new EtwProcessEventSource(paths: new LUAV.Sensor.Providers.Paths.DevicePathConverter());
var lineage = new LUAV.Core.Lineage.ProcessLineageTracker();

Console.WriteLine($"Listening for {seconds}s...");
try
{
    await foreach (var e in source.ReadEventsAsync(cts.Token))
    {
        lineage.Apply(e);
        Console.WriteLine($"{e.Timestamp:HH:mm:ss.fff} {e.Action,-5} pid={e.ProcessId} ppid={e.ParentProcessId} {e.Target}");
        if (e.Action == "start" && e.ProcessId is { } pid)
        {
            var chain = lineage.GetAncestry(pid).Skip(1).Select(n => Path.GetFileName(n.Image) ?? n.ProcessId.ToString(CultureInfo.InvariantCulture));
            Console.WriteLine($"    lineage: {string.Join(" <- ", chain)}");
        }
    }
}
catch (OperationCanceledException)
{
}

var h = source.GetHealth();
Console.WriteLine($"Health: {h.State} events={h.EventCount} dropped={h.DroppedEvents} reason={h.Reason ?? "-"}");
