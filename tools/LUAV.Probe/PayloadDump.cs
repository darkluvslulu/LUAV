using LUAV.Sensor.Providers.Etw;

using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

/// <summary>Diagnostic: prints the raw payload field names and values of Kernel-Process start/stop events.</summary>
internal static class PayloadDump
{
    public static void Run(int seconds)
    {
        using var session = new TraceEventSession("LUAV-Probe-PayloadDump") { StopOnDispose = true };
        session.EnableProvider(KernelProcessNormalizer.ProviderId, TraceEventLevel.Informational, KernelProcessNormalizer.ProcessKeyword);
        var shown = 0;
        session.Source.Dynamic.All += data =>
        {
            if (data.ProviderGuid != KernelProcessNormalizer.ProviderId || shown >= 6)
            {
                return;
            }

            shown++;
            Console.WriteLine($"id={(int)data.ID} v{data.Version} {data.EventName}");
            for (var i = 0; i < data.PayloadNames.Length; i++)
            {
                var v = data.PayloadValue(i);
                Console.WriteLine($"   {data.PayloadNames[i],-32} {v?.GetType().Name,-10} {v}");
            }
        };
        using var timer = new Timer(_ => session.Stop(), null, TimeSpan.FromSeconds(seconds), Timeout.InfiniteTimeSpan);
        // Generate one harmless process so there is something to show.
        using (var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/d /c exit 0") { UseShellExecute = false, CreateNoWindow = true }))
        {
            p?.WaitForExit();
        }

        session.Source.Process();
    }
}