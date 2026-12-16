using System.Diagnostics;
using System.Reflection;

using LUAV.Contracts.Ipc;
using LUAV.Core.Sensors;

using Microsoft.Extensions.Hosting.WindowsServices;

namespace LUAV.Service.Ipc;

/// <summary>Executes allow-listed, already-authorised commands. Read-only in this build.</summary>
internal sealed class IpcRequestHandler
{
    private readonly Func<Domain.Health.HealthReport> _health;
    private readonly SensorRegistry _sensors;
    private readonly ServerInfoDto _server;
    private readonly IReadOnlyList<SettingDto> _settings;

    /// <param name="health">Collects current health. A delegate, not the aggregator, because the aggregator includes
    /// the pipe server's own health and the pipe server depends on this handler (no construction cycle).</param>
    /// <param name="sensors">Sensor registry.</param>
    /// <param name="settings">Effective configuration, captured once at start (options are not reloaded at runtime).</param>
    public IpcRequestHandler(Func<Domain.Health.HealthReport> health, SensorRegistry sensors, IReadOnlyList<SettingDto>? settings = null)
    {
        _settings = settings ?? [];
        _health = health ?? throw new ArgumentNullException(nameof(health));
        _sensors = sensors ?? throw new ArgumentNullException(nameof(sensors));
        using var self = Process.GetCurrentProcess();
        _server = new ServerInfoDto(
            typeof(IpcRequestHandler).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown",
            self.Id,
            new DateTimeOffset(self.StartTime.ToUniversalTime(), TimeSpan.Zero),
            WindowsServiceHelpers.IsWindowsService());
    }

    public IpcResponse Execute(IpcRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return request.Command switch
        {
            IpcCommand.GetHealth => new IpcResponse(IpcProtocol.Version, request.RequestId, null, IpcProtocol.ToDto(_health()), Server: _server),
            IpcCommand.GetSensors => new IpcResponse(IpcProtocol.Version, request.RequestId, null, null, Sensors(), _server),
            IpcCommand.GetSettings => new IpcResponse(IpcProtocol.Version, request.RequestId, null, null, Server: _server, Settings: _settings),
            _ => Error(request.RequestId, "ipc.command", "Unknown command."),
        };
    }

    public static IpcResponse Error(Guid requestId, string code, string message) =>
        new(IpcProtocol.Version, requestId, new IpcError(code, message), null);

    private List<SensorDto> Sensors() =>
    [
        .. _sensors.GetStatuses().Select(s => new SensorDto(
            s.SourceId,
            s.DisplayName,
            s.Health?.State.ToString() ?? s.Implementation.ToString(),
            s.Detail,
            s.Health?.LastEventAt,
            s.Health?.Metrics.Delivered ?? 0,
            s.Health?.Metrics.Dropped ?? 0,
            s.Health?.Metrics.Lost,
            s.Health?.Metrics.EventsPerSecond ?? 0)),
    ];
}