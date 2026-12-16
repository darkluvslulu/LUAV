using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

using LUAV.Core.Sensors;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers;
using LUAV.Sensor.Providers.Etw;
using LUAV.Service;
using LUAV.Service.Hosting;
using LUAV.Windows.Paths;
using LUAV.Windows.Security;

using Microsoft.Win32;

namespace LUAV.Tests.Windows;

/// <summary>Scripted test double for any ETW session (production uses the real session).</summary>
internal sealed class ScriptedEtwTrace<TRecord>(IReadOnlyList<TRecord> records, bool endUnexpectedly = false, long? lost = null) : IEtwTrace<TRecord>
    where TRecord : struct
{
    private readonly ManualResetEventSlim _stopped = new();
    private Action<TRecord>? _onRecord;

    public bool Disposed { get; private set; }

    public long? EventsLost => lost;

    public void Start(Action<TRecord> onRecord) => _onRecord = onRecord;

    public void Process()
    {
        foreach (var r in records)
        {
            _onRecord!(r);
        }

        if (!endUnexpectedly)
        {
            _stopped.Wait(TimeSpan.FromSeconds(30));
        }
    }

    public void Stop() => _stopped.Set();

    public void Dispose()
    {
        Disposed = true;
        _stopped.Dispose();
    }
}

internal static class SensorRun
{
    public static async Task<List<SensorEvent>> Read(IEventSource s, int take, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        var list = new List<SensorEvent>();
        try
        {
            await foreach (var e in s.ReadEventsAsync(cts.Token))
            {
                list.Add(e);
                if (list.Count >= take)
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }

        return list;
    }
}

[Trait("Category", "Unit")]
public sealed class KernelFileSensorTests
{
    private static readonly DateTimeOffset T = DateTimeOffset.UtcNow.AddSeconds(-5);
    private static readonly EventEnvelope Env = new("etw.kernel-file", 1, DateTimeOffset.UtcNow);

    private static KernelFileRecord R(int id, ulong key, string? path, double ms = 0, int pid = 100) => new(id, T.AddMilliseconds(ms), pid, key, path);

    private static EtwFileEventSource Source(IReadOnlyList<KernelFileRecord> records, EtwFileSourceOptions? o = null) =>
        new(o ?? new EtwFileSourceOptions { VisibilitySelfTest = false }, () => true, null, () => new ScriptedEtwTrace<KernelFileRecord>(records));

    [Theory]
    [InlineData(KernelFileNormalizer.CreateNewFileId, EventAction.FileCreate)]
    [InlineData(KernelFileNormalizer.WriteId, EventAction.FileWrite)]
    [InlineData(KernelFileNormalizer.DeletePathId, EventAction.FileDelete)]
    public void Maps_kernel_file_events(int id, EventAction expected)
    {
        var e = Assert.IsType<FileEvent>(new KernelFileNormalizer().Normalize(R(id, 1, @"C:\x.txt"), Env));
        Assert.Equal(expected, e.Action);
        Assert.Equal(@"C:\x.txt", e.Path);
        Assert.Equal(100, e.Process!.Value.ProcessId);
        Assert.Null(e.Process.Value.StartTime); // not invented: Kernel-File carries only the PID
    }

    [Theory]
    [InlineData(KernelFileNormalizer.NameCreateId)]
    [InlineData(12)]
    [InlineData(999)]
    public void Bookkeeping_and_unknown_ids_are_not_events(int id) =>
        Assert.Null(new KernelFileNormalizer().Normalize(R(id, 1, @"C:\x"), Env));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Missing_path_is_rejected_not_invented(string? path) =>
        Assert.Null(new KernelFileNormalizer().Normalize(R(KernelFileNormalizer.CreateNewFileId, 1, path), Env));

    [Fact]
    public void Negative_pid_or_missing_timestamp_is_rejected()
    {
        Assert.Null(new KernelFileNormalizer().Normalize(R(KernelFileNormalizer.CreateNewFileId, 1, @"C:\x", pid: -1), Env));
        Assert.Null(new KernelFileNormalizer().Normalize(new KernelFileRecord(KernelFileNormalizer.CreateNewFileId, default, 1, 1, @"C:\x"), Env));
    }

    [Fact]
    public async Task Writes_resolve_names_coalesce_and_unknown_files_are_filtered()
    {
        var source = Source(
        [
            R(KernelFileNormalizer.NameCreateId, 7, @"C:\data\a.docx"),
            R(KernelFileNormalizer.WriteId, 7, null, 10),
            R(KernelFileNormalizer.WriteId, 7, null, 300), // same process+file within 1 s: coalesced
            R(KernelFileNormalizer.WriteId, 8, null, 400), // name never seen: filtered, not guessed
            R(KernelFileNormalizer.WriteId, 7, null, 1500), // window passed: delivered again
            R(KernelFileNormalizer.WriteId, 7, null, 1600, pid: 200), // other process: own window
        ]);
        var events = await SensorRun.Read(source, 3, TimeSpan.FromSeconds(10));
        Assert.Equal(3, events.Count);
        Assert.All(events, e => Assert.Equal(@"C:\data\a.docx", ((FileEvent)e).Path));
        Assert.Equal([100, 100, 200], events.Select(e => e.Process!.Value.ProcessId));
        Assert.Equal(2, source.GetHealth().Metrics.Filtered);
    }

    [Fact]
    public async Task Name_delete_unmaps_the_key()
    {
        var source = Source(
        [
            R(KernelFileNormalizer.NameCreateId, 7, @"C:\a"),
            R(KernelFileNormalizer.NameDeleteId, 7, null),
            R(KernelFileNormalizer.WriteId, 7, null, 10),
            R(KernelFileNormalizer.CreateNewFileId, 0, @"C:\b", 20),
        ]);
        var events = await SensorRun.Read(source, 1, TimeSpan.FromSeconds(10));
        Assert.Equal(@"C:\b", ((FileEvent)Assert.Single(events)).Path);
        Assert.Equal(1, source.GetHealth().Metrics.Filtered);
    }

    [Fact]
    public async Task Name_table_is_bounded()
    {
        var records = Enumerable.Range(1, 40).Select(i => R(KernelFileNormalizer.NameCreateId, (ulong)i, $@"C:\f{i}")).ToList();
        records.Add(R(KernelFileNormalizer.CreateNewFileId, 0, @"C:\end", 5));
        var source = Source(records, new EtwFileSourceOptions { VisibilitySelfTest = false, MaxTrackedNames = 16 });
        _ = await SensorRun.Read(source, 1, TimeSpan.FromSeconds(10));
        Assert.True(source.NameTableResets >= 2);
    }

    [Fact]
    public async Task Coalescing_can_be_disabled()
    {
        var source = Source(
        [
            R(KernelFileNormalizer.NameCreateId, 7, @"C:\a"),
            R(KernelFileNormalizer.WriteId, 7, null, 1),
            R(KernelFileNormalizer.WriteId, 7, null, 2),
        ], new EtwFileSourceOptions { VisibilitySelfTest = false, WriteCoalesceWindow = TimeSpan.Zero });
        Assert.Equal(2, (await SensorRun.Read(source, 2, TimeSpan.FromSeconds(10))).Count);
    }
}

[Trait("Category", "Unit")]
public sealed class KernelRegistrySensorTests
{
    private static readonly DateTimeOffset T = DateTimeOffset.UtcNow.AddSeconds(-5);
    private static readonly EventEnvelope Env = new("etw.kernel-registry", 1, DateTimeOffset.UtcNow);

    [Theory]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\X", @"HKLM\SOFTWARE\X")]
    [InlineData(@"\registry\machine", "HKLM")]
    [InlineData(@"\REGISTRY\USER\S-1-5-21-1\Software\Run\", @"HKU\S-1-5-21-1\Software\Run")]
    [InlineData(@"\REGISTRY\A\{guid}\Key", @"\REGISTRY\A\{guid}\Key")]
    [InlineData(@"Software\Relative", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void Normalizes_kernel_paths_and_refuses_relative_ones(string? kernel, string? expected) =>
        Assert.Equal(expected, RegistryPaths.Normalize(kernel));

    [Theory]
    [InlineData(@"\REGISTRY\USER\S-1", @"Software\K", @"\REGISTRY\USER\S-1\Software\K")]
    [InlineData(@"\REGISTRY\USER\S-1\", @"Software\K", @"\REGISTRY\USER\S-1\Software\K")]
    [InlineData("", @"\REGISTRY\MACHINE\K", @"\REGISTRY\MACHINE\K")]
    [InlineData(@"\REGISTRY\MACHINE", @"\REGISTRY\MACHINE\Abs", @"\REGISTRY\MACHINE\Abs")]
    [InlineData(null, @"Rel", "Rel")]
    [InlineData(@"\REGISTRY\MACHINE\K", null, @"\REGISTRY\MACHINE\K")]
    public void Joins_create_key_names(string? baseName, string? relative, string expected) =>
        Assert.Equal(expected, RegistryPaths.Join(baseName, relative));

    [Fact]
    public void Set_value_keeps_default_value_distinguishable()
    {
        var e = Assert.IsType<RegistryEvent>(new KernelRegistryNormalizer().Normalize(new(KernelRegistryNormalizer.SetValueId, T, 5, 0, null, @"\REGISTRY\MACHINE\K", null), Env));
        Assert.Equal(EventAction.RegistrySetValue, e.Action);
        Assert.Equal(string.Empty, e.ValueName);
        Assert.Equal(@"HKLM\K", e.KeyPath);
    }

    [Fact]
    public void Key_delete_has_no_value_name_value_delete_has_one()
    {
        var n = new KernelRegistryNormalizer();
        Assert.Null(((RegistryEvent)n.Normalize(new(KernelRegistryNormalizer.DeleteKeyId, T, 5, 0, null, @"\REGISTRY\MACHINE\K", null), Env)!).ValueName);
        Assert.Equal("v", ((RegistryEvent)n.Normalize(new(KernelRegistryNormalizer.DeleteValueId, T, 5, 0, null, @"\REGISTRY\MACHINE\K", "v"), Env)!).ValueName);
    }

    [Fact]
    public void Unresolvable_key_is_rejected()
    {
        Assert.Null(new KernelRegistryNormalizer().Normalize(new(KernelRegistryNormalizer.SetValueId, T, 5, 0, null, "JustAName", "v"), Env));
    }

    [Fact]
    public async Task Failed_operations_and_opening_existing_keys_are_filtered()
    {
        var source = new EtwRegistryEventSource(new EtwRegistrySourceOptions { VisibilitySelfTest = false }, () => true, null, () => new ScriptedEtwTrace<KernelRegistryRecord>(
        [
            new(KernelRegistryNormalizer.SetValueId, T, 5, 0xC0000022, null, @"\REGISTRY\MACHINE\K", "denied"), // access denied
            new(KernelRegistryNormalizer.CreateKeyId, T, 5, 0, 2, null, null, KeyObject: 1, RelativeName: @"\REGISTRY\MACHINE\Existing"), // opened existing
            new(KernelRegistryNormalizer.CreateKeyId, T, 5, 0, 1, null, null, KeyObject: 2, RelativeName: @"\REGISTRY\MACHINE\New"),
        ]));
        var e = Assert.Single(await SensorRun.Read(source, 1, TimeSpan.FromSeconds(10)));
        Assert.Equal(@"HKLM\New", ((RegistryEvent)e).KeyPath);
        Assert.Equal(2, source.GetHealth().Metrics.Filtered);
    }
}

[Trait("Category", "Unit")]
public sealed class KernelNetworkSensorTests
{
    private static readonly DateTimeOffset T = DateTimeOffset.UtcNow.AddSeconds(-5);
    private static readonly EventEnvelope Env = new("etw.kernel-network", 1, DateTimeOffset.UtcNow);

    [Fact]
    public void Ports_are_converted_from_network_byte_order() =>
        Assert.Equal(443, EtwNetworkEventSource.NetworkPort(0xBB01));

    [Fact]
    public void Ipv4_is_decoded_from_raw_in_addr() =>
        Assert.Equal(IPAddress.Parse("127.0.0.1"), EtwNetworkEventSource.V4(0x0100007F));

    [Fact]
    public void Ipv6_requires_sixteen_bytes()
    {
        Assert.Equal(IPAddress.IPv6Loopback, EtwNetworkEventSource.V6(IPAddress.IPv6Loopback.GetAddressBytes()));
        Assert.Null(EtwNetworkEventSource.V6([1, 2, 3]));
        Assert.Null(EtwNetworkEventSource.V6(null));
    }

    [Theory]
    [InlineData(KernelNetworkNormalizer.ConnectV4Id, EventAction.NetworkConnect)]
    [InlineData(KernelNetworkNormalizer.ConnectV6Id, EventAction.NetworkConnect)]
    [InlineData(KernelNetworkNormalizer.AcceptV4Id, EventAction.NetworkAccept)]
    [InlineData(KernelNetworkNormalizer.AcceptV6Id, EventAction.NetworkAccept)]
    public void Maps_connection_events(int id, EventAction expected)
    {
        var e = Assert.IsType<NetworkEvent>(new KernelNetworkNormalizer().Normalize(new(id, T, 9, IPAddress.Loopback, 50000, IPAddress.Parse("10.0.0.1"), 443), Env));
        Assert.Equal(expected, e.Action);
        Assert.Equal(new IPEndPoint(IPAddress.Loopback, 50000), e.Local);
        Assert.Equal(new IPEndPoint(IPAddress.Parse("10.0.0.1"), 443), e.Remote);
        Assert.Equal(NetworkTransport.Tcp, e.Transport);
    }

    [Fact]
    public void Missing_address_or_unknown_id_is_rejected()
    {
        var n = new KernelNetworkNormalizer();
        Assert.Null(n.Normalize(new(KernelNetworkNormalizer.ConnectV4Id, T, 9, null, 1, IPAddress.Loopback, 2), Env));
        Assert.Null(n.Normalize(new(10, T, 9, IPAddress.Loopback, 1, IPAddress.Loopback, 2), Env)); // data sent: not collected
    }
}

[Trait("Category", "Unit")]
public sealed class KernelImageSensorTests
{
    private static readonly EventEnvelope Env = new("etw.kernel-image", 1, DateTimeOffset.UtcNow);

    [Fact]
    public void Maps_image_load()
    {
        var e = Assert.IsType<ImageLoadEvent>(new KernelImageNormalizer().Normalize(new(5, DateTimeOffset.UtcNow, 42, 0x7FF0000, 0x1000, @"C:\Windows\System32\ntdll.dll"), Env));
        Assert.Equal(EventAction.ImageLoad, e.Action);
        Assert.Equal(SensorEventKind.Image, e.Kind);
        Assert.Equal(42, e.Process!.Value.ProcessId);
        Assert.Equal(0x7FF0000UL, e.ImageBase);
        Assert.True(SensorEventValidator.Validate(e, DateTimeOffset.UtcNow).IsSuccess);
    }

    [Fact]
    public void Missing_path_or_wrong_id_is_rejected()
    {
        Assert.Null(new KernelImageNormalizer().Normalize(new(5, DateTimeOffset.UtcNow, 42, null, null, null), Env));
        Assert.Null(new KernelImageNormalizer().Normalize(new(6, DateTimeOffset.UtcNow, 42, null, null, @"C:\x.dll"), Env));
    }

    [Fact]
    public void Validator_requires_the_loading_process()
    {
        var e = new ImageLoadEvent { EventId = Guid.NewGuid(), SourceId = "s", Sequence = 1, Timestamp = DateTimeOffset.UtcNow, ReceivedAt = DateTimeOffset.UtcNow, Action = EventAction.ImageLoad, Path = @"C:\x.dll" };
        Assert.Equal("event.process.missing", SensorEventValidator.Validate(e, DateTimeOffset.UtcNow).Error!.Code);
    }

    [Fact]
    public void Image_action_does_not_fit_another_event_type()
    {
        var e = new FileEvent { EventId = Guid.NewGuid(), SourceId = "s", Sequence = 1, Timestamp = DateTimeOffset.UtcNow, ReceivedAt = DateTimeOffset.UtcNow, Action = EventAction.ImageLoad, Path = @"C:\x.dll" };
        Assert.Equal("event.kind.mismatch", SensorEventValidator.Validate(e, DateTimeOffset.UtcNow).Error!.Code);
    }
}

[Trait("Category", "Unit")]
public sealed class EtwSourceLifecycleTests
{
    private static readonly DateTimeOffset T = DateTimeOffset.UtcNow.AddSeconds(-5);

    private static KernelImageRecord Img(int pid) => new(5, T, pid, null, null, $@"C:\p{pid}.dll");

    [Fact]
    public async Task Source_restarts_after_a_clean_stop()
    {
        var traces = new List<ScriptedEtwTrace<KernelImageRecord>>();
        var source = new EtwImageLoadEventSource(new EtwImageLoadSourceOptions { VisibilitySelfTest = false }, () => true, null, () =>
        {
            var t = new ScriptedEtwTrace<KernelImageRecord>([Img(traces.Count + 1)]);
            traces.Add(t);
            return t;
        }, null);

        var first = await SensorRun.Read(source, 1, TimeSpan.FromSeconds(10));
        Assert.Equal(SensorHealthState.Stopped, source.GetHealth().State);
        var second = await SensorRun.Read(source, 1, TimeSpan.FromSeconds(10));

        Assert.Equal(1, Assert.Single(first).Process!.Value.ProcessId);
        Assert.Equal(2, Assert.Single(second).Process!.Value.ProcessId);
        Assert.Equal(SensorHealthState.Stopped, source.GetHealth().State);
        Assert.All(traces, t => Assert.True(t.Disposed)); // no session leaked across runs
    }

    [Fact]
    public async Task Source_can_start_again_after_being_unavailable()
    {
        var elevated = false;
        var source = new EtwImageLoadEventSource(new EtwImageLoadSourceOptions { VisibilitySelfTest = false }, () => elevated, null, () => new ScriptedEtwTrace<KernelImageRecord>([Img(1)]), null);
        Assert.Empty(await SensorRun.Read(source, 1, TimeSpan.FromSeconds(5)));
        Assert.Equal(SensorHealthState.Unavailable, source.GetHealth().State);

        elevated = true;
        Assert.Single(await SensorRun.Read(source, 1, TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public async Task Events_keep_order_and_sequences_increase()
    {
        var source = new EtwImageLoadEventSource(new EtwImageLoadSourceOptions { VisibilitySelfTest = false }, () => true, null, () => new ScriptedEtwTrace<KernelImageRecord>([.. Enumerable.Range(1, 50).Select(Img)]), null);
        var events = await SensorRun.Read(source, 50, TimeSpan.FromSeconds(10));
        Assert.Equal(Enumerable.Range(1, 50), events.Select(e => e.Process!.Value.ProcessId));
        Assert.Equal(events.Select(e => e.Sequence).Order(), events.Select(e => e.Sequence));
    }

    [Fact]
    public async Task Provider_loss_degrades_a_running_activity_sensor()
    {
        var source = new EtwImageLoadEventSource(new EtwImageLoadSourceOptions { VisibilitySelfTest = false }, () => true, null, () => new ScriptedEtwTrace<KernelImageRecord>([Img(1)], lost: 3), null);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await foreach (var _ in source.ReadEventsAsync(cts.Token))
        {
            var h = source.GetHealth();
            Assert.Equal(SensorHealthState.Degraded, h.State);
            Assert.Equal(3, h.Metrics.Lost);
            break;
        }
    }

    [Fact]
    public async Task Self_test_failure_names_the_sensor_specific_event()
    {
        var source = new EtwImageLoadEventSource(new EtwImageLoadSourceOptions { SelfTestTimeout = TimeSpan.FromMilliseconds(300) }, () => true, null, () => new ScriptedEtwTrace<KernelImageRecord>([]), _ => Task.FromResult(4242));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var read = SensorRun.Read(source, 1, TimeSpan.FromSeconds(3));
        var deadline = DateTime.UtcNow.AddSeconds(3);
        while (DateTime.UtcNow < deadline && source.GetHealth().State != SensorHealthState.Degraded)
        {
            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        var h = source.GetHealth();
        Assert.Equal(SensorHealthState.Degraded, h.State);
        Assert.Contains("image load in canary process 4242", h.Reason, StringComparison.Ordinal);
        await read;
    }
}

[Trait("Category", "Unit")]
public sealed class SensorConfigurationTests
{
    [Fact]
    public void All_optional_sensors_are_on_by_default()
    {
        var registry = ServiceComposition.CreateSensors(new LuavServiceOptions(), TimeProvider.System);
        Assert.Equal(
            new[] { EtwFileEventSource.Id, EtwImageLoadEventSource.Id, EtwNetworkEventSource.Id, EtwProcessEventSource.Id, EtwRegistryEventSource.Id },
            registry.Sources.Select(s => s.SourceId).Order(StringComparer.Ordinal).ToArray());
    }

    [Fact]
    public void Switched_off_sensors_are_reported_disabled_not_hidden_or_faked()
    {
        var options = new LuavServiceOptions { Sensors = new SensorSwitches { File = false, Registry = false, Network = false, ImageLoads = false } };
        var registry = ServiceComposition.CreateSensors(options, TimeProvider.System);
        Assert.Equal(EtwProcessEventSource.Id, Assert.Single(registry.Sources).SourceId);
        var statuses = registry.GetStatuses();
        foreach (var id in new[] { EtwFileEventSource.Id, EtwRegistryEventSource.Id, EtwNetworkEventSource.Id, EtwImageLoadEventSource.Id })
        {
            var s = Assert.Single(statuses, x => x.SourceId == id);
            Assert.Equal(SensorImplementation.DisabledByConfiguration, s.Implementation);
            Assert.Equal(LUAV.Domain.Health.HealthStatus.Unavailable, s.Status);
            Assert.StartsWith("Disabled by configuration (Luav:Sensors:", s.Detail, StringComparison.Ordinal);
        }
    }
}

/// <summary>
/// Real ETW sessions with controlled, harmless actions. Requires an elevated run; skipped otherwise. Uses its own
/// session names so it never takes over an installed LUAV service's sessions.
/// </summary>
[Trait("RequiresAdmin", "true")]
[Trait("Category", "Integration")]
public sealed class LiveActivitySensorTests
{
    private static async Task<List<SensorEvent>> Observe(IEventSource source, Func<Task> act, Func<SensorEvent, bool> want, TimeSpan timeout)
    {
        Assert.SkipUnless(ProcessPrivileges.IsElevated(), "Requires an elevated (administrator) test run: kernel ETW providers need administrator rights.");
        using var cts = new CancellationTokenSource(timeout);
        var seen = new List<SensorEvent>();
        var reader = Task.Run(async () =>
        {
            try
            {
                await foreach (var e in source.ReadEventsAsync(cts.Token))
                {
                    if (want(e))
                    {
                        seen.Add(e);
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
        });

        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (source.GetHealth().State is not (SensorHealthState.Healthy or SensorHealthState.Degraded) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50);
        }

        await act();
        await Task.Delay(TimeSpan.FromSeconds(3));
        await cts.CancelAsync();
        await reader;
        Assert.Equal(SensorHealthState.Stopped, source.GetHealth().State); // clean shutdown
        return seen;
    }

    [Fact]
    public async Task File_sensor_sees_create_write_and_delete_of_a_temp_file()
    {
        var path = Path.Combine(Path.GetTempPath(), $"luav-test-{Guid.NewGuid():N}.tmp");
        var source = new EtwFileEventSource(new EtwFileSourceOptions { SessionName = "LUAV-Test-File", VisibilitySelfTest = false }, paths: new DevicePathConverter());
        var seen = await Observe(source, async () =>
        {
            await File.WriteAllTextAsync(path, "LUAV");
            File.Delete(path);
        }, e => e is FileEvent f && string.Equals(f.Path, path, StringComparison.OrdinalIgnoreCase), TimeSpan.FromSeconds(30));

        var actions = seen.Select(e => e.Action).ToHashSet();
        Assert.Contains(EventAction.FileCreate, actions);
        Assert.Contains(EventAction.FileWrite, actions);
        Assert.Contains(EventAction.FileDelete, actions);
        Assert.All(seen, e => Assert.Equal(Environment.ProcessId, e.Process!.Value.ProcessId));
    }

    [Fact]
    public async Task Network_sensor_sees_both_ends_of_a_loopback_connection()
    {
        int listen = 0, client = 0;
        var source = new EtwNetworkEventSource(new EtwNetworkSourceOptions { SessionName = "LUAV-Test-Network", VisibilitySelfTest = false });
        var seen = await Observe(source, async () =>
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            listen = ((IPEndPoint)l.LocalEndpoint).Port;
            using var c = new TcpClient();
            var accept = l.AcceptTcpClientAsync();
            await c.ConnectAsync(IPAddress.Loopback, listen);
            client = ((IPEndPoint)c.Client.LocalEndPoint!).Port;
            using var s = await accept;
            l.Stop();
        }, e => e is NetworkEvent, TimeSpan.FromSeconds(30));

        var connect = Assert.Single(seen.OfType<NetworkEvent>(), n => n.Action == EventAction.NetworkConnect && n.Local.Port == client);
        Assert.Equal(listen, connect.Remote.Port);
        Assert.Equal(Environment.ProcessId, connect.Process!.Value.ProcessId);
        var accepted = Assert.Single(seen.OfType<NetworkEvent>(), n => n.Action == EventAction.NetworkAccept && n.Local.Port == listen);
        Assert.Equal(client, accepted.Remote.Port);
    }

    [Fact]
    public async Task Image_sensor_sees_dll_loads_of_a_child_process()
    {
        var pid = 0;
        var source = new EtwImageLoadEventSource(new EtwImageLoadSourceOptions { SessionName = "LUAV-Test-Image", VisibilitySelfTest = false }, paths: new DevicePathConverter());
        var seen = await Observe(source, async () =>
        {
            using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/d /c exit 0") { UseShellExecute = false, CreateNoWindow = true })!;
            pid = p.Id;
            await p.WaitForExitAsync();
        }, e => e is ImageLoadEvent, TimeSpan.FromSeconds(30));

        var mine = seen.OfType<ImageLoadEvent>().Where(i => i.Process!.Value.ProcessId == pid).ToList();
        Assert.Contains(mine, i => i.Path.EndsWith(@"\cmd.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(mine, i => i.Path.EndsWith(@"\ntdll.dll", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Registry_sensor_sees_changes_to_a_volatile_key()
    {
        var name = $"LUAV-Test-{Guid.NewGuid():N}";
        var source = new EtwRegistryEventSource(new EtwRegistrySourceOptions { SessionName = "LUAV-Test-Registry", VisibilitySelfTest = false });
        var seen = await Observe(source, () =>
        {
            using (var k = Registry.CurrentUser.CreateSubKey(@"Software\" + name, true, RegistryOptions.Volatile))
            {
                k.SetValue("v", 1);
            }

            Registry.CurrentUser.DeleteSubKey(@"Software\" + name);
            return Task.CompletedTask;
        }, e => e is RegistryEvent r && r.KeyPath.EndsWith(name, StringComparison.OrdinalIgnoreCase), TimeSpan.FromSeconds(30));

        var actions = seen.Select(e => e.Action).ToHashSet();
        Assert.Contains(EventAction.RegistryCreateKey, actions);
        Assert.Contains(EventAction.RegistrySetValue, actions);
        Assert.Contains(EventAction.RegistryDelete, actions);
    }
}
[Trait("Category", "Unit")]
public sealed class KernelFileRenameTests
{
    private static readonly DateTimeOffset T = DateTimeOffset.UtcNow.AddSeconds(-5);

    [Fact]
    public async Task Rename_reports_old_name_from_the_table_and_new_name_from_the_event()
    {
        var source = new EtwFileEventSource(new EtwFileSourceOptions { VisibilitySelfTest = false }, () => true, null, () => new ScriptedEtwTrace<KernelFileRecord>(
        [
            new(KernelFileNormalizer.NameCreateId, T, 9, 7, @"C:\t\a.tmp"),
            new(KernelFileNormalizer.RenamePathId, T, 9, 8, @"C:\t\x.tmp"), // earlier name unknown: filtered
            new(KernelFileNormalizer.RenamePathId, T, 9, 7, @"C:\t\b.tmp"),
            new(KernelFileNormalizer.DeletePathId, T, 9, 7, @"C:\t\b.tmp"),
        ]));
        var events = await SensorRun.Read(source, 2, TimeSpan.FromSeconds(10));
        var rename = Assert.IsType<FileEvent>(events[0]);
        Assert.Equal(EventAction.FileRename, rename.Action);
        Assert.Equal(@"C:\t\a.tmp", rename.Path);
        Assert.Equal(@"C:\t\b.tmp", rename.NewPath);
        Assert.True(SensorEventValidator.Validate(rename, DateTimeOffset.UtcNow).IsSuccess);
        Assert.Equal(1, source.GetHealth().Metrics.Filtered);
    }
}
[Trait("Category", "Unit")]
public sealed class KernelRegistryHandleTests
{
    private static readonly DateTimeOffset T = DateTimeOffset.UtcNow.AddSeconds(-5);
    private const int Create = KernelRegistryNormalizer.CreateKeyId;
    private const int Open = KernelRegistryNormalizer.OpenKeyId;
    private const int Close = KernelRegistryNormalizer.CloseKeyId;
    private const int Set = KernelRegistryNormalizer.SetValueId;

    private static async Task<(IReadOnlyList<SensorEvent> Events, EtwRegistryEventSource Source)> Run(int expect, params KernelRegistryRecord[] records)
    {
        var source = new EtwRegistryEventSource(new EtwRegistrySourceOptions { VisibilitySelfTest = false, MaxTrackedKeys = 3 }, () => true, null, () => new ScriptedEtwTrace<KernelRegistryRecord>(records));
        return (await SensorRun.Read(source, expect, TimeSpan.FromSeconds(10)), source);
    }

    [Fact]
    public async Task Value_set_through_a_tracked_handle_gets_the_complete_path()
    {
        var (events, _) = await Run(1,
            new(Open, T, 5, 0, null, null, null, KeyObject: 10, BaseName: @"\REGISTRY\USER\S-1", RelativeName: @"Software\Run"),
            new(Set, T, 5, 0, null, null, "evil", KeyObject: 10));
        var e = Assert.IsType<RegistryEvent>(Assert.Single(events));
        Assert.Equal(@"HKU\S-1\Software\Run", e.KeyPath);
        Assert.True(e.KeyPathComplete);
        Assert.Equal("evil", e.ValueName);
    }

    [Fact]
    public async Task Child_of_a_tracked_handle_resolves_through_its_parent()
    {
        var (events, _) = await Run(1,
            new(Open, T, 5, 0, null, null, null, KeyObject: 10, RelativeName: @"\REGISTRY\MACHINE\SOFTWARE"),
            new(Create, T, 5, 0, 1, null, null, KeyObject: 11, BaseObject: 10, RelativeName: "NewKey"));
        var e = Assert.IsType<RegistryEvent>(Assert.Single(events));
        Assert.Equal(@"HKLM\SOFTWARE\NewKey", e.KeyPath);
        Assert.True(e.KeyPathComplete);
    }

    [Fact]
    public async Task Key_relative_to_an_unseen_handle_is_reported_partial_never_rooted()
    {
        // As seen live: BaseName empty, base handle opened before tracing began.
        var (events, _) = await Run(2,
            new(Create, T, 5, 0, 1, null, null, KeyObject: 20, BaseObject: 999, BaseName: string.Empty, RelativeName: @"Software\LUAVDUMP"),
            new(Set, T, 5, 0, null, null, "probe", KeyObject: 20));
        Assert.All(events, e =>
        {
            var r = Assert.IsType<RegistryEvent>(e);
            Assert.Equal(@"Software\LUAVDUMP", r.KeyPath);
            Assert.False(r.KeyPathComplete);
            Assert.True(SensorEventValidator.Validate(r, DateTimeOffset.UtcNow).IsSuccess);
        });
    }

    [Fact]
    public async Task Closed_handle_is_forgotten_so_a_reused_object_is_not_misnamed()
    {
        var (events, source) = await Run(1,
            new(Open, T, 5, 0, null, null, null, KeyObject: 10, RelativeName: @"\REGISTRY\MACHINE\A"),
            new(Close, T, 5, 0, null, null, null, KeyObject: 10),
            new(Set, T, 5, 0, null, null, "v", KeyObject: 10), // unknown now: filtered
            new(Open, T, 5, 0, null, null, null, KeyObject: 10, RelativeName: @"\REGISTRY\MACHINE\B"),
            new(Set, T, 5, 0, null, null, "v", KeyObject: 10));
        Assert.Equal(@"HKLM\B", ((RegistryEvent)Assert.Single(events)).KeyPath);
        Assert.Equal(1, source.GetHealth().Metrics.Filtered);
    }

    [Fact]
    public async Task Handle_table_is_bounded_and_resets_are_counted()
    {
        var (events, source) = await Run(1,
            new(Open, T, 5, 0, null, null, null, KeyObject: 1, RelativeName: @"\REGISTRY\MACHINE\1"),
            new(Open, T, 5, 0, null, null, null, KeyObject: 2, RelativeName: @"\REGISTRY\MACHINE\2"),
            new(Open, T, 5, 0, null, null, null, KeyObject: 3, RelativeName: @"\REGISTRY\MACHINE\3"),
            new(Open, T, 5, 0, null, null, null, KeyObject: 4, RelativeName: @"\REGISTRY\MACHINE\4"), // bound 3: reset
            new(Set, T, 5, 0, null, null, "v", KeyObject: 1), // forgotten by the reset: filtered
            new(Set, T, 5, 0, null, null, "v", KeyObject: 4));
        Assert.Equal(@"HKLM\4", ((RegistryEvent)Assert.Single(events)).KeyPath);
        Assert.Equal(1, source.KeyTableResets);
    }

    [Theory]
    [InlineData(@"HKLM\SOFTWARE", true)]
    [InlineData("HKU", true)]
    [InlineData(@"\REGISTRY\A\x", true)]
    [InlineData(@"HKLMX\Software", false)]
    [InlineData(@"Software\Run", false)]
    public void Rooted_paths_are_recognised(string path, bool rooted) =>
        Assert.Equal(rooted, SensorEventValidator.IsRootedRegistryPath(path));

    [Fact]
    public void Validator_rejects_a_partial_path_that_claims_a_root_and_a_complete_one_that_does_not()
    {
        static RegistryEvent E(string key, bool complete) => new()
        {
            EventId = Guid.NewGuid(),
            SourceId = "etw.kernel-registry",
            Sequence = 1,
            Timestamp = T,
            ReceivedAt = T,
            Action = EventAction.RegistrySetValue,
            Process = new ProcessIdentity(5, null),
            KeyPath = key,
            KeyPathComplete = complete,
        };
        Assert.Equal("event.registry.partial_rooted", SensorEventValidator.Validate(E(@"HKLM\X", false), DateTimeOffset.UtcNow).Error!.Code);
        Assert.Equal("event.registry.not_rooted", SensorEventValidator.Validate(E(@"Software\X", true), DateTimeOffset.UtcNow).Error!.Code);
    }
}