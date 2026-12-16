using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;

using LUAV.Contracts.Ipc;

using Microsoft.Win32.SafeHandles;

namespace LUAV.Desktop.Services;

/// <summary>How the desktop is connected to the service.</summary>
internal enum ConnectionKind
{
    /// <summary>No LUAV service is installed.</summary>
    NotInstalled,

    /// <summary>Installed but not running, or not answering.</summary>
    NotRunning,

    /// <summary>Connected to the verified LUAV service.</summary>
    Connected,

    /// <summary>Connected to a development (console) service; identity not verified. Only with an explicit flag.</summary>
    DevelopmentUnverified,

    /// <summary>The pipe is answered by a process that is not the LUAV service. Nothing was sent.</summary>
    Refused,

    /// <summary>Connected, but the exchange failed.</summary>
    Error,
}

/// <summary>Result of one status query.</summary>
internal sealed record ServiceQueryResult(ConnectionKind Kind, string Detail, HealthSnapshotDto? Health = null, IReadOnlyList<SensorDto>? Sensors = null, ServerInfoDto? Server = null, IReadOnlyList<SettingDto>? Settings = null);

/// <summary>
/// Desktop side of the control pipe. Before sending anything it checks that the process serving the pipe is the
/// process the Service Control Manager reports for the LUAV service (pipe-squatting defence). The desktop only
/// reads status; it performs no privileged operation.
/// </summary>
internal sealed partial class ServiceClient(string pipeName, Func<ServiceState> queryService, bool allowDevelopmentServer, TimeSpan connectTimeout)
{
    /// <summary>Client for the real LUAV service.</summary>
    public static ServiceClient ForLuav(bool allowDevelopmentServer) =>
        new(IpcProtocol.PipeName, () => ServiceControl.Query(ServiceControl.LuavServiceName), allowDevelopmentServer, TimeSpan.FromSeconds(2));

    /// <summary>Number of requests actually written to a pipe (for tests).</summary>
    public int RequestsSent { get; private set; }

    public async Task<ServiceQueryResult> QueryAsync(CancellationToken ct)
    {
        var service = queryService();
        if (!allowDevelopmentServer)
        {
            if (!service.Installed)
            {
                return new(ConnectionKind.NotInstalled, service.Detail ?? "The LUAV service is not installed.");
            }

            if (!service.Running)
            {
                return new(ConnectionKind.NotRunning, "The LUAV service is installed but not running.");
            }
        }

        await using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync(connectTimeout, ct).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return new(ConnectionKind.NotRunning, service.Running ? "The LUAV service is running but its control pipe is not answering." : "No LUAV service is answering.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new(ConnectionKind.Error, $"Cannot connect to the control pipe: {ex.Message}");
        }

        var serverPid = GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid) ? (int?)pid : null;
        var kind = ConnectionKind.Connected;
        if (serverPid is null || !service.Running || service.ProcessId != serverPid)
        {
            if (!allowDevelopmentServer)
            {
                return new(ConnectionKind.Refused, $"The process answering on the LUAV pipe (pid {serverPid?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "?"}) is not the LUAV service. Nothing was sent.");
            }

            if (serverPid is null || !IsDevelopmentServiceImage(serverPid.Value))
            {
                return new(ConnectionKind.Refused, "The process answering on the LUAV pipe is not LUAV.Service.exe. Nothing was sent.");
            }

            kind = ConnectionKind.DevelopmentUnverified;
        }

        try
        {
            var health = await SendAsync(pipe, IpcCommand.GetHealth, ct).ConfigureAwait(false);
            var sensors = await SendAsync(pipe, IpcCommand.GetSensors, ct).ConfigureAwait(false);
            if (health.Error is { } e1 || sensors.Error is { } e2)
            {
                var err = health.Error ?? sensors.Error!;
                return new(ConnectionKind.Error, $"The service refused the request ({err.Code}).");
            }

            // GetSettings is newer than the other commands: an older service refuses it, which leaves settings unknown, not failed.
            IReadOnlyList<SettingDto>? settings = null;
            try
            {
                var s = await SendAsync(pipe, IpcCommand.GetSettings, ct).ConfigureAwait(false);
                settings = s.Error is null ? s.Settings : null;
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException)
            {
                settings = null; // an older service may drop the connection on an unknown command
            }

            var detail = kind == ConnectionKind.Connected
                ? "Connected to the LUAV service (identity verified with the Service Control Manager)."
                : "Connected to a development LUAV.Service console host. Its identity is not verified.";
            return new(kind, detail, health.Health, sensors.Sensors, health.Server, settings);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            return new(ConnectionKind.Error, $"The exchange with the service failed: {ex.Message}");
        }
    }

    private async Task<IpcResponse> SendAsync(Stream pipe, IpcCommand command, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        var id = Guid.NewGuid();
        await IpcFraming.WriteAsync(pipe, IpcProtocol.Encode(new IpcRequest(IpcProtocol.Version, id, command)), timeout.Token).ConfigureAwait(false);
        RequestsSent++;
        var frame = await IpcFraming.ReadAsync(pipe, timeout.Token).ConfigureAwait(false)
            ?? throw new IOException("The service closed the connection.");
        if (!frame.IsSuccess)
        {
            throw new InvalidDataException(frame.Error!.Message);
        }

        var response = IpcProtocol.DecodeResponse(frame.Value);
        if (!response.IsSuccess || response.Value.RequestId != id && response.Value.Error is null)
        {
            throw new InvalidDataException("The service sent an invalid or mismatched response.");
        }

        return response.Value;
    }

    private static bool IsDevelopmentServiceImage(int processId)
    {
        try
        {
            using var p = Process.GetProcessById(processId);
            return string.Equals(Path.GetFileName(p.MainModule?.FileName), "LUAV.Service.exe", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
}