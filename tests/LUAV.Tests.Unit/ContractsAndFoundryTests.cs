using System.Text;

using LUAV.Contracts.Ipc;
using LUAV.Domain.Health;
using LUAV.Foundry;

namespace LUAV.Tests.Unit;

[Trait("Category", "Security")]
[Trait("Category", "Regression")]
public sealed class IpcProtocolTests
{
    private static byte[] Json(string s) => Encoding.UTF8.GetBytes(s);

    [Fact]
    public void Round_trips_a_valid_request()
    {
        var req = new IpcRequest(IpcProtocol.Version, Guid.NewGuid(), IpcCommand.GetHealth);
        Assert.Equal(req, IpcProtocol.DecodeRequest(IpcProtocol.Encode(req)).Value);
    }

    [Theory]
    [InlineData("""{"version":1,"requestId":"6f1c2b9e-0000-0000-0000-000000000001","command":"GetHealth","extra":1}""", "ipc.malformed")]
    [InlineData("""{"version":2,"requestId":"6f1c2b9e-0000-0000-0000-000000000001","command":"GetHealth"}""", "ipc.version")]
    [InlineData("""{"version":1,"requestId":"00000000-0000-0000-0000-000000000000","command":"GetHealth"}""", "ipc.request_id")]
    [InlineData("""{"version":1,"requestId":"6f1c2b9e-0000-0000-0000-000000000001","command":"DeleteEverything"}""", "ipc.malformed")]
    [InlineData("""{"version":1,"requestId":"6f1c2b9e-0000-0000-0000-000000000001","command":99}""", "ipc.malformed")]
    [InlineData("""{"version":1,"requestId":"6f1c2b9e-0000-0000-0000-000000000001"}""", "ipc.malformed")]
    [InlineData("not json", "ipc.malformed")]
    [InlineData("null", "ipc.malformed")]
    public void Rejects_invalid_requests(string json, string code) =>
        Assert.Equal(code, IpcProtocol.DecodeRequest(Json(json)).Error?.Code);

    [Fact]
    public void Rejects_empty_and_oversize()
    {
        Assert.Equal("ipc.size", IpcProtocol.DecodeRequest([]).Error?.Code);
        Assert.Equal("ipc.size", IpcProtocol.DecodeRequest(new byte[IpcProtocol.MaxMessageBytes + 1]).Error?.Code);
    }

    [Fact]
    public void Health_response_round_trips_with_string_enums()
    {
        var report = HealthReport.From([new ComponentHealth("storage", HealthStatus.Healthy, null, DateTimeOffset.UnixEpoch)], DateTimeOffset.UnixEpoch);
        var resp = new IpcResponse(IpcProtocol.Version, Guid.NewGuid(), null, IpcProtocol.ToDto(report));
        var bytes = IpcProtocol.Encode(resp);
        var decoded = IpcProtocol.DecodeResponse(bytes).Value;
        Assert.Equal(HealthStatus.Healthy, decoded.Health!.Overall);
        Assert.Equal("storage", Assert.Single(decoded.Health.Components).Component);
        Assert.Contains("\"Healthy\"", Encoding.UTF8.GetString(bytes), StringComparison.Ordinal);
    }
}

public sealed class FoundryTests
{
    [Fact]
    public void Verify_runs_every_gate_in_order() =>
        Assert.Equal(["restore", "build", "test", "format", "audit"], GateCatalog.For("verify").Select(g => g.Name));

    [Fact]
    public void Unknown_command_has_no_gates() => Assert.Empty(GateCatalog.For("rm -rf"));

    [Fact]
    public void Finds_repository_root_from_nested_directory()
    {
        var root = Repository.FindRoot(AppContext.BaseDirectory);
        Assert.NotNull(root);
        Assert.True(File.Exists(Path.Combine(root, "LUAV.slnx")));
    }
}
[Trait("Category", "Regression")]
public sealed class FoundryAuditGateTests
{
    [Fact]
    public void Audit_gate_inspects_output_because_the_tool_exits_zero_on_findings() =>
        Assert.Equal("has the following vulnerable packages", GateCatalog.For("audit").Single().FailIfOutputContains);
}