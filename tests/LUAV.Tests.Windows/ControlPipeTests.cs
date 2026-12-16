using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

using LUAV.Contracts.Ipc;
using LUAV.Core.Health;
using LUAV.Core.Persistence;
using LUAV.Core.Sensors;
using LUAV.Desktop.Services;
using LUAV.Desktop.ViewModels;
using LUAV.Domain.Health;
using LUAV.Sensor.Providers;
using LUAV.Service.Ipc;
using LUAV.Windows.Ipc;

using Microsoft.Extensions.Logging.Abstractions;

namespace LUAV.Tests.Windows;

public sealed class IpcFramingTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Round_trips_a_message()
    {
        using var ms = new MemoryStream();
        await IpcFraming.WriteAsync(ms, "{\"a\":1}"u8.ToArray(), Ct);
        ms.Position = 0;
        var frame = await IpcFraming.ReadAsync(ms, Ct);
        Assert.Equal("{\"a\":1}", Encoding.UTF8.GetString(frame!.Value.Value));
        Assert.Null(await IpcFraming.ReadAsync(ms, Ct)); // clean end of stream
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(IpcProtocol.MaxMessageBytes + 1)]
    [InlineData(int.MaxValue)]
    public async Task Rejects_bad_length_before_reading_payload(int length)
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, length);
        using var ms = new MemoryStream(header);
        var frame = await IpcFraming.ReadAsync(ms, Ct);
        Assert.Equal("ipc.size", frame!.Value.Error!.Code);
    }

    [Fact]
    public async Task Truncated_header_or_payload_is_an_error()
    {
        using var shortHeader = new MemoryStream([1, 0]);
        Assert.Equal("ipc.truncated", (await IpcFraming.ReadAsync(shortHeader, Ct))!.Value.Error!.Code);

        using var shortBody = new MemoryStream([10, 0, 0, 0, 1, 2, 3]);
        Assert.Equal("ipc.truncated", (await IpcFraming.ReadAsync(shortBody, Ct))!.Value.Error!.Code);
    }

    [Fact]
    public async Task Writer_refuses_empty_or_oversized_payloads()
    {
        using var ms = new MemoryStream();
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => IpcFraming.WriteAsync(ms, Array.Empty<byte>(), Ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => IpcFraming.WriteAsync(ms, new byte[IpcProtocol.MaxMessageBytes + 1], Ct));
    }
}

[Trait("Category", "Security")]
public sealed class IpcAuthorizerTests
{
    private static PipeCaller Caller(bool interactive = true, bool network = false, bool anonymous = false, bool admin = false, bool system = false, string? sid = "S-1-5-21-1-2-3-1001") =>
        new(1234, sid, interactive, network, anonymous, admin, system, 1, @"C:\x.exe");

    [Fact]
    public void Every_command_has_a_role() =>
        Assert.All(Enum.GetValues<IpcCommand>(), c => Assert.NotNull(IpcAuthorizer.RequiredRole(c)));

    [Fact]
    public void Network_and_anonymous_callers_are_denied_every_role()
    {
        foreach (var role in Enum.GetValues<IpcRole>())
        {
            Assert.False(IpcAuthorizer.Authorize(Caller(network: true, admin: true), role).Allowed);
            Assert.False(IpcAuthorizer.Authorize(Caller(anonymous: true, admin: true), role).Allowed);
            Assert.False(IpcAuthorizer.Authorize(Caller(sid: null, admin: true), role).Allowed);
        }
    }

    [Fact]
    public void Read_needs_an_interactive_user_or_a_privileged_caller()
    {
        Assert.True(IpcAuthorizer.Authorize(Caller(), IpcRole.Read).Allowed);
        Assert.True(IpcAuthorizer.Authorize(Caller(interactive: false, admin: true), IpcRole.Read).Allowed);
        Assert.False(IpcAuthorizer.Authorize(Caller(interactive: false), IpcRole.Read).Allowed); // e.g. another service account
    }

    [Fact]
    public void Operate_needs_elevation_and_administer_is_disabled()
    {
        Assert.False(IpcAuthorizer.Authorize(Caller(), IpcRole.Operate).Allowed);
        Assert.True(IpcAuthorizer.Authorize(Caller(admin: true), IpcRole.Operate).Allowed);
        Assert.False(IpcAuthorizer.Authorize(Caller(admin: true), IpcRole.Administer).Allowed);
        Assert.False(IpcAuthorizer.Authorize(Caller(system: true), IpcRole.Administer).Allowed);
    }
}

[Trait("Category", "Security")]
public sealed class ThrottledAuditSinkTests
{
    private sealed class StepClock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }

    private sealed class MemoryAudit : IAuditLog
    {
        public List<AuditEntry> Entries { get; } = [];

        public Task<StoredAuditEntry> AppendAsync(AuditEntry entry, CancellationToken ct)
        {
            Entries.Add(entry);
            return Task.FromResult(new StoredAuditEntry(Entries.Count, entry, "h"));
        }

        public Task<IReadOnlyList<StoredAuditEntry>> GetRecentAsync(int limit, CancellationToken ct) => throw new NotSupportedException();

        public Task<Domain.Results.Result> VerifyAsync(CancellationToken ct) => throw new NotSupportedException();
    }

    private static AuditEntry Entry(DateTimeOffset at) => new(at, "S-1", "ipc.rejected", null, AuditOutcome.Denied, "x");

    [Fact]
    public async Task Limits_entries_per_minute_and_reports_suppressed_count()
    {
        var log = new MemoryAudit();
        var clock = new StepClock(DateTimeOffset.Parse("2026-12-15T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
        var sink = new ThrottledAuditSink(log, () => true, clock, limit: 2);
        for (var i = 0; i < 5; i++)
        {
            await sink.RecordAsync(Entry(clock.GetUtcNow()), CancellationToken.None);
        }

        Assert.Equal(2, log.Entries.Count);
        Assert.Equal(3, sink.Suppressed);
        clock.Advance(TimeSpan.FromMinutes(1));
        await sink.RecordAsync(Entry(clock.GetUtcNow()), CancellationToken.None);
        Assert.Equal(3, log.Entries.Count);
        Assert.Contains("3 earlier IPC audit entries suppressed", log.Entries[^1].Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Writes_nothing_while_storage_is_not_ready()
    {
        var log = new MemoryAudit();
        var sink = new ThrottledAuditSink(log, () => false, TimeProvider.System);
        await sink.RecordAsync(Entry(DateTimeOffset.UtcNow), CancellationToken.None);
        Assert.Empty(log.Entries);
    }
}

/// <summary>Real named-pipe server and clients in this process, on a unique pipe name.</summary>
[Trait("Category", "Security")]
public sealed class ControlPipeServerTests : IAsyncLifetime
{
    private readonly string _pipe = "LUAV.Test." + Guid.NewGuid().ToString("N");
    private readonly List<AuditEntry> _audit = [];
    private ControlPipeServer _server = null!;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class ListSink(List<AuditEntry> list) : IIpcAuditSink
    {
        public Task RecordAsync(AuditEntry entry, CancellationToken ct)
        {
            lock (list)
            {
                list.Add(entry);
            }

            return Task.CompletedTask;
        }
    }

    internal static ControlPipeServer NewServer(string pipe, IIpcAuditSink sink, TimeSpan? readTimeout = null)
    {
        var registry = new SensorRegistry([], SensorCatalog.Unavailable());
        var aggregator = new HealthAggregator([registry], TimeProvider.System);
        return new ControlPipeServer(
            new ControlPipeOptions { PipeName = pipe, ReadTimeout = readTimeout ?? TimeSpan.FromSeconds(5) },
            new IpcRequestHandler(aggregator.Collect, registry, LUAV.Service.Ipc.ServiceSettingsReport.From(new LUAV.Service.Hosting.LuavServiceOptions { Inspection = { YaraLibraryPath = @"C:\x\yara_x_capi.dll" } })),
            sink,
            TimeProvider.System,
            NullLogger<ControlPipeServer>.Instance);
    }

    public async ValueTask InitializeAsync()
    {
        _server = NewServer(_pipe, new ListSink(_audit), TimeSpan.FromMilliseconds(500));
        await _server.StartAsync(CancellationToken.None);
        Assert.True(SpinWait.SpinUntil(() => _server.Listening, TimeSpan.FromSeconds(5)));
    }

    public async ValueTask DisposeAsync()
    {
        await _server.StopAsync(CancellationToken.None);
        _server.Dispose();
    }

    private async Task<NamedPipeClientStream> ConnectAsync()
    {
        var client = new NamedPipeClientStream(".", _pipe, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await client.ConnectAsync(TimeSpan.FromSeconds(5), Ct);
        return client;
    }

    private static async Task<IpcResponse> ExchangeAsync(Stream pipe, byte[] payload)
    {
        await IpcFraming.WriteAsync(pipe, payload, TestContext.Current.CancellationToken);
        var frame = await IpcFraming.ReadAsync(pipe, TestContext.Current.CancellationToken);
        return IpcProtocol.DecodeResponse(frame!.Value.Value).Value;
    }

    private static byte[] Request(IpcCommand command, Guid? id = null) =>
        IpcProtocol.Encode(new IpcRequest(IpcProtocol.Version, id ?? Guid.NewGuid(), command));

    private static void SkipUnlessReadAllowed()
    {
        using var me = WindowsIdentity.GetCurrent();
        var interactive = me.Groups?.Any(g => g.Value == "S-1-5-4") == true;
        var admin = new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator);
        Assert.SkipUnless(interactive || admin || me.IsSystem, "The test account is neither interactive nor an administrator, so the Read role is (correctly) denied.");
    }

    [Fact]
    public async Task Serves_health_and_sensors_to_an_interactive_caller()
    {
        SkipUnlessReadAllowed();
        await using var client = await ConnectAsync();
        var id = Guid.NewGuid();
        var health = await ExchangeAsync(client, Request(IpcCommand.GetHealth, id));
        Assert.Null(health.Error);
        Assert.Equal(id, health.RequestId);
        Assert.NotNull(health.Health);
        Assert.Equal(Environment.ProcessId, health.Server!.ProcessId);
        Assert.False(health.Server.RunningAsService);

        var sensors = await ExchangeAsync(client, Request(IpcCommand.GetSensors));
        Assert.NotEmpty(sensors.Sensors!); // the unavailable catalogue entries are listed, not hidden
        Assert.All(sensors.Sensors!, s => Assert.NotEqual("Healthy", s.State));
        Assert.Equal(2, _server.Served);
    }

    [Fact]
    public async Task Serves_settings_read_only_to_an_interactive_caller()
    {
        SkipUnlessReadAllowed();
        await using var client = await ConnectAsync();
        var r = await ExchangeAsync(client, Request(IpcCommand.GetSettings));
        Assert.Null(r.Error);
        Assert.Contains(r.Settings!, s => s.Group == "Sensors" && s.Name == "File activity");
        Assert.DoesNotContain(r.Settings!, s => s.Value.Contains(".dll", StringComparison.OrdinalIgnoreCase)); // library paths are never reported
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"version\":1,\"requestId\":\"6f0f5d5e-4d0c-4f5e-9d1f-1a2b3c4d5e6f\",\"command\":\"GetHealth\",\"extra\":1}")]
    [InlineData("{\"version\":1,\"requestId\":\"6f0f5d5e-4d0c-4f5e-9d1f-1a2b3c4d5e6f\",\"command\":1}")]
    [InlineData("{\"version\":1,\"requestId\":\"6f0f5d5e-4d0c-4f5e-9d1f-1a2b3c4d5e6f\",\"command\":\"RunScript\"}")]
    [InlineData("{\"version\":2,\"requestId\":\"6f0f5d5e-4d0c-4f5e-9d1f-1a2b3c4d5e6f\",\"command\":\"GetHealth\"}")]
    public async Task Malformed_unknown_or_extra_property_requests_are_rejected_and_audited(string json)
    {
        SkipUnlessReadAllowed();
        await using var client = await ConnectAsync();
        var response = await ExchangeAsync(client, Encoding.UTF8.GetBytes(json));
        Assert.NotNull(response.Error);
        Assert.Null(response.Health);
        Assert.Equal("Request rejected.", response.Error!.Message); // generic: no internals
        Assert.True(SpinWait.SpinUntil(() => { lock (_audit) { return _audit.Any(a => a.Action == "ipc.rejected" && a.Outcome == AuditOutcome.Denied); } }, TimeSpan.FromSeconds(5)));
        Assert.Equal(0, _server.Served);
    }

    [Fact]
    public async Task Oversized_length_is_rejected_and_the_connection_closed()
    {
        SkipUnlessReadAllowed();
        await using var client = await ConnectAsync();
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, IpcProtocol.MaxMessageBytes + 1);
        await client.WriteAsync(header, Ct);
        await client.FlushAsync(Ct);
        var frame = await IpcFraming.ReadAsync(client, Ct);
        Assert.Equal("ipc.size", IpcProtocol.DecodeResponse(frame!.Value.Value).Value.Error!.Code);
        Assert.Null(await IpcFraming.ReadAsync(client, Ct)); // server closed the connection
    }

    [Fact]
    public async Task Repeated_rejections_disconnect_the_client()
    {
        SkipUnlessReadAllowed();
        await using var client = await ConnectAsync();
        for (var i = 0; i < 3; i++)
        {
            Assert.NotNull((await ExchangeAsync(client, "{}"u8.ToArray())).Error);
        }

        Assert.Null(await IpcFraming.ReadAsync(client, Ct));
    }

    [Fact]
    public async Task Idle_clients_are_disconnected()
    {
        await using var client = await ConnectAsync();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        cts.CancelAfter(TimeSpan.FromSeconds(10));
        Assert.Null(await IpcFraming.ReadAsync(client, cts.Token)); // closed after the 500 ms read timeout
    }

    [Fact]
    public async Task A_second_server_cannot_take_over_the_pipe_name()
    {
        var audit = new List<AuditEntry>();
        using var squatter = NewServer(_pipe, new ListSink(audit));
        await squatter.StartAsync(CancellationToken.None);
        Assert.True(SpinWait.SpinUntil(() => squatter.CheckHealth(DateTimeOffset.UtcNow).Single().Status == HealthStatus.Faulted, TimeSpan.FromSeconds(5)));
        Assert.Contains(audit, a => a.Action == "ipc.start_failed" && a.Outcome == AuditOutcome.Failed);
        await squatter.StopAsync(CancellationToken.None);
        Assert.True(_server.Listening); // the original keeps serving
    }

    [Fact]
    public void Pipe_dacl_denies_network_and_anonymous_and_withholds_instance_creation_from_users()
    {
        var security = ControlPipeSecurity.Create();
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();
        Assert.True(security.AreAccessRulesProtected);
        Assert.Contains(rules, r => r.IdentityReference.Value == "S-1-5-2" && r.AccessControlType == AccessControlType.Deny);
        Assert.Contains(rules, r => r.IdentityReference.Value == "S-1-5-7" && r.AccessControlType == AccessControlType.Deny);
        var interactive = rules.Single(r => r.IdentityReference.Value == "S-1-5-4");
        Assert.Equal(AccessControlType.Allow, interactive.AccessControlType);
        Assert.Equal(0, (int)(interactive.PipeAccessRights & PipeAccessRights.CreateNewInstance));
        Assert.DoesNotContain(rules, r => r.IdentityReference.Value is "S-1-1-0" or "S-1-5-11" or "S-1-5-32-545"); // Everyone, Authenticated Users, Users
    }

    [Fact]
    public async Task Caller_identity_comes_from_the_kernel()
    {
        PipeCaller? seen;
        var name = "LUAV.Test." + Guid.NewGuid().ToString("N");
        await using var server = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, ControlPipeSecurity.Create());
        var accept = server.WaitForConnectionAsync(Ct);
        await using var c2 = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await c2.ConnectAsync(TimeSpan.FromSeconds(5), Ct);
        await accept;
        seen = PipeIdentity.IdentifyClient(server);
        using var me = WindowsIdentity.GetCurrent();
        Assert.Equal(Environment.ProcessId, seen.ProcessId);
        Assert.Equal(me.User!.Value, seen.UserSid);
        Assert.False(seen.IsNetwork);
        Assert.False(seen.IsAnonymous);
        Assert.EndsWith(".exe", seen.ImagePath, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Anonymous_impersonation_level_is_treated_as_anonymous_and_refused()
    {
        var name = "LUAV.Test." + Guid.NewGuid().ToString("N");
        await using var server = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, ControlPipeSecurity.Create());
        var accept = server.WaitForConnectionAsync(Ct);
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous);
        await client.ConnectAsync(TimeSpan.FromSeconds(5), Ct);
        await accept;
        var caller = PipeIdentity.IdentifyClient(server);
        Assert.True(caller.IsAnonymous);
        Assert.False(IpcAuthorizer.Authorize(caller, IpcRole.Read).Allowed);
    }

    [Fact]
    public async Task Desktop_client_refuses_a_server_that_is_not_the_LUAV_service_and_sends_nothing()
    {
        // The SCM says the LUAV service runs in another process; the pipe is served by this test process.
        var client = new ServiceClient(_pipe, () => new ServiceState(true, true, int.MaxValue - 7, null), allowDevelopmentServer: false, TimeSpan.FromSeconds(5));
        var result = await client.QueryAsync(Ct);
        Assert.Equal(ConnectionKind.Refused, result.Kind);
        Assert.Equal(0, client.RequestsSent);
        Assert.Null(result.Health);
        Assert.Equal(0, _server.Served);
    }

    [Fact]
    public async Task Desktop_development_mode_still_refuses_a_non_LUAV_image()
    {
        var client = new ServiceClient(_pipe, () => new ServiceState(false, false, null, "not installed"), allowDevelopmentServer: true, TimeSpan.FromSeconds(5));
        var result = await client.QueryAsync(Ct);
        Assert.Equal(ConnectionKind.Refused, result.Kind); // served by the test host, not LUAV.Service.exe
        Assert.Equal(0, client.RequestsSent);
    }

    [Fact]
    public async Task Desktop_client_reads_health_from_the_verified_service()
    {
        SkipUnlessReadAllowed();
        var client = new ServiceClient(_pipe, () => new ServiceState(true, true, Environment.ProcessId, null), allowDevelopmentServer: false, TimeSpan.FromSeconds(5));
        var result = await client.QueryAsync(Ct);
        Assert.Equal(ConnectionKind.Connected, result.Kind);
        Assert.NotNull(result.Health);
        Assert.NotNull(result.Sensors);

        var overview = new OverviewViewModel(new BuildInfo());
        overview.Apply(result, DateTimeOffset.UtcNow);
        Assert.True(overview.HasServiceData);
        Assert.Equal("Connected", overview.ConnectionState);
        Assert.DoesNotContain(overview.Components, c => c.Name.StartsWith("sensor:", StringComparison.Ordinal)); // sensors are listed separately
        Assert.NotEmpty(overview.Sensors);
        Assert.Equal("Not protecting", overview.ProtectionHeadline);
    }

    [Fact]
    public async Task Desktop_reports_not_installed_without_connecting()
    {
        var client = new ServiceClient(_pipe, () => new ServiceState(false, false, null, "Service is not installed."), allowDevelopmentServer: false, TimeSpan.FromSeconds(5));
        var result = await client.QueryAsync(Ct);
        Assert.Equal(ConnectionKind.NotInstalled, result.Kind);
        Assert.Equal(0, client.RequestsSent);

        var overview = new OverviewViewModel(new BuildInfo());
        overview.Apply(result, DateTimeOffset.UtcNow);
        Assert.False(overview.HasServiceData);
        Assert.Equal("Service not installed", overview.ConnectionState);
        Assert.Empty(overview.Components);
    }
}

/// <summary>
/// Checks the installed LUAV service from an ordinary (non-elevated) user process. Skipped, with the reason,
/// unless the service is installed and running (tools/service.ps1).
/// </summary>
[Trait("RequiresService", "true")]
public sealed class InstalledServiceTests
{
    [Fact]
    public async Task Verified_connection_shows_real_service_health()
    {
        var state = ServiceControl.Query(ServiceControl.LuavServiceName);
        Assert.SkipUnless(state.Running, "The LUAV service is not installed and running (see tools/service.ps1).");

        var result = await ServiceClient.ForLuav(allowDevelopmentServer: false).QueryAsync(TestContext.Current.CancellationToken);
        Assert.Equal(ConnectionKind.Connected, result.Kind);
        Assert.True(result.Server!.RunningAsService);
        Assert.Equal(state.ProcessId, result.Server.ProcessId);

        var components = result.Health!.Components.ToDictionary(c => c.Component, StringComparer.Ordinal);
        Assert.Equal(HealthStatus.Healthy, components["ipc"].Status);
        Assert.Equal(HealthStatus.Healthy, components["storage"].Status);
        Assert.Equal(HealthStatus.Healthy, components["service:data-acl"].Status);
        Assert.Equal("Healthy", result.Sensors!.Single(s => s.Id == "etw.kernel-process").State);
        Assert.All(result.Health.Components.Where(c => c.Component.StartsWith("capability:", StringComparison.Ordinal)), c => Assert.Equal(HealthStatus.Unavailable, c.Status));
    }
}

/// <summary>
/// Builds the real service container (not hand-made objects). Regression: a construction cycle
/// (HealthAggregator → ControlPipeServer → IpcRequestHandler → HealthAggregator) hung the installed service at
/// startup while every hand-built unit test passed.
/// </summary>
[Trait("Category", "Regression")]
public sealed class ServiceCompositionTests
{
    [Fact]
    public async Task Real_container_resolves_every_hosted_service_and_answers_health()
    {
        var data = Path.Combine(Path.GetTempPath(), "luav-composition-" + Guid.NewGuid().ToString("N"));
        var builder = Microsoft.Extensions.Hosting.Host.CreateApplicationBuilder(["--Luav:DataDirectory=" + data]);
        LUAV.Service.ServiceComposition.Configure(builder);
        using var host = builder.Build();

        var resolve = Task.Run(() =>
        {
            var hosted = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetServices<Microsoft.Extensions.Hosting.IHostedService>(host.Services).ToList();
            var handler = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<IpcRequestHandler>(host.Services);
            return (hosted.Count, handler.Execute(new IpcRequest(IpcProtocol.Version, Guid.NewGuid(), IpcCommand.GetHealth)));
        });
        var (count, response) = await resolve.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);

        Assert.True(count >= 4);
        Assert.Null(response.Error);
        Assert.Contains(response.Health!.Components, c => c.Component == "ipc");
        Assert.Contains(response.Health.Components, c => c.Component == "service:data-acl");
        try
        {
            Directory.Delete(data, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}