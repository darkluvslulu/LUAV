using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

using LUAV.Intelligence;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers.Etw;
using LUAV.Windows.Paths;
using LUAV.Windows.Security;

namespace LUAV.Tests.Windows;

/// <summary>
/// Real M4 ETW events into the M6 engine: a controlled child process chain and a loopback connection must be correlated
/// with the right process instances. Needs administrator rights; skipped (with the reason) otherwise.
/// </summary>
[Trait("Category", "Integration")]
public sealed class LiveIntelligenceTests
{
    [Fact]
    public async Task Real_process_and_network_events_correlate_to_process_instances()
    {
        Assert.SkipUnless(ProcessPrivileges.IsElevated(), "Requires an elevated (administrator) test run: kernel ETW providers need administrator rights.");
        var paths = new DevicePathConverter();
        IEventSource[] sources =
        [
            new EtwProcessEventSource(new EtwProcessSourceOptions { SessionName = "LUAV-Test-Intel-Process" }, paths: paths),
            new EtwNetworkEventSource(new EtwNetworkSourceOptions { SessionName = "LUAV-Test-Intel-Network", VisibilitySelfTest = false }),
        ];
        var core = new IntelligenceCore();
        using var engine = new IntelligenceEngine(core, null, null, () => [.. sources.Select(s => s.GetHealth())]);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var pumps = sources.Select(s => Task.Run(async () =>
        {
            try
            {
                await foreach (var e in s.ReadEventsAsync(cts.Token))
                {
                    engine.Offer(e);
                }
            }
            catch (OperationCanceledException)
            {
            }
        })).ToList();
        var run = engine.RunAsync(cts.Token);

        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (sources.Any(s => s.GetHealth().State is not (SensorHealthState.Healthy or SensorHealthState.Degraded)) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        // Controlled actions: cmd.exe starting a second cmd.exe, and a loopback TCP connection from this process.
        var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using (var outer = Process.Start(new ProcessStartInfo(cmd, "/c \"" + cmd + "\" /c exit 0") { CreateNoWindow = true, UseShellExecute = false })!)
        {
            await outer.WaitForExitAsync(cts.Token);
            var outerPid = outer.Id;
            int listen;
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            listen = ((IPEndPoint)l.LocalEndpoint).Port;
            using (var c = new TcpClient())
            {
                var accept = l.AcceptTcpClientAsync(cts.Token);
                await c.ConnectAsync(IPAddress.Loopback, listen, cts.Token);
                using var s = await accept;
            }

            l.Stop();
            await Task.Delay(TimeSpan.FromSeconds(4), TestContext.Current.CancellationToken); // reorder window (2 s) plus a tick
            await cts.CancelAsync();
            await Task.WhenAll(pumps);
            await run;

            var instances = core.Graph.History(cmd);
            var outerNode = Assert.Single(instances, n => n.ProcessId == outerPid && !n.IdentityUncertain);
            var inner = Assert.Single(instances, n => n.ParentKey == outerNode.Key);
            Assert.NotNull(inner.Exited);
            Assert.Contains(outerNode.Key, core.Graph.Ancestors(inner.Key).Select(a => a.Key));

            var self = core.Graph.Attribute(Environment.ProcessId, DateTimeOffset.UtcNow);
            Assert.Contains(self.Remotes, r => r.EndsWith(":" + listen.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal));
            Assert.True(core.Counters.Processed > 0);
        }
    }
}