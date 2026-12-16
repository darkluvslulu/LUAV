using LUAV.Sensor.Providers.Etw;

using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Win32;

/// <summary>
/// Diagnostic: prints raw payload field names, types and values of one provider's events, to verify field semantics
/// against real data. For registry and file the probe performs marked harmless actions and prints only events whose
/// payload mentions the marker.
/// </summary>
internal static class PayloadDump
{
    public static void Run(int seconds, string provider = "process")
    {
        var marker = "LUAVDUMP" + Guid.NewGuid().ToString("N")[..8].ToUpperInvariant();
        var (guid, keywords, ids) = provider switch
        {
            "registry" => (KernelRegistryNormalizer.ProviderId, KernelRegistryNormalizer.Keywords, KernelRegistryNormalizer.EventIds),
            "file" => (KernelFileNormalizer.ProviderId, KernelFileNormalizer.Keywords, (IReadOnlyList<int>)[KernelFileNormalizer.RenamePathId, 19, 29]),
            _ => (KernelProcessNormalizer.ProviderId, KernelProcessNormalizer.ProcessKeyword, null),
        };
        var filterByMarker = provider is "registry" or "file";
        if (provider == "file")
        {
            keywords |= 0x20; // FILEIO: also show SetInformation-class rename events (19/29) for comparison
        }

        using var session = new TraceEventSession("LUAV-Probe-PayloadDump") { StopOnDispose = true };
        session.EnableProvider(guid, TraceEventLevel.Informational, keywords, ids is null ? null : new TraceEventProviderOptions { EventIDsToEnable = [.. ids] });
        var shown = 0;
        session.Source.Dynamic.All += data =>
        {
            if (data.ProviderGuid != guid || shown >= 40)
            {
                return;
            }

            if (filterByMarker && !Enumerable.Range(0, data.PayloadNames.Length).Any(i => data.PayloadValue(i) is string s && s.Contains(marker, StringComparison.OrdinalIgnoreCase)))
            {
                return;
            }

            shown++;
            Console.WriteLine($"id={(int)data.ID} v{data.Version} {data.EventName} headerPid={data.ProcessID}");
            for (var i = 0; i < data.PayloadNames.Length; i++)
            {
                var v = data.PayloadValue(i);
                Console.WriteLine($"   {data.PayloadNames[i],-32} {v?.GetType().Name,-10} {v}");
            }
        };
        using var timer = new Timer(_ => session.Stop(), null, TimeSpan.FromSeconds(seconds), Timeout.InfiniteTimeSpan);
        var actions = Task.Run(async () =>
        {
            await Task.Delay(1500).ConfigureAwait(false);
            switch (provider)
            {
                case "registry":
                    using (var key = Registry.CurrentUser.CreateSubKey(@"Software\" + marker, writable: true, RegistryOptions.Volatile))
                    {
                        key.SetValue("probe", 1, RegistryValueKind.DWord);
                        key.DeleteValue("probe");
                    }

                    Registry.CurrentUser.DeleteSubKey(@"Software\" + marker);
                    break;
                case "file":
                    var a = Path.Combine(Path.GetTempPath(), marker + "-a.tmp");
                    var b = Path.Combine(Path.GetTempPath(), marker + "-b.tmp");
                    await File.WriteAllTextAsync(a, "x").ConfigureAwait(false);
                    File.Move(a, b);
                    File.Delete(b);
                    break;
                default:
                    using (var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/d /c exit 0") { UseShellExecute = false, CreateNoWindow = true }))
                    {
                        p?.WaitForExit();
                    }

                    break;
            }
        });
        Console.WriteLine($"Dumping {provider} for {seconds}s (marker {marker})");
        session.Source.Process();
        actions.GetAwaiter().GetResult();
    }
}