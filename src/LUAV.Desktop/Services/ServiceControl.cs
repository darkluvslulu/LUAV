using System.Runtime.InteropServices;

namespace LUAV.Desktop.Services;

/// <summary>State of a Windows service as reported by the Service Control Manager.</summary>
/// <param name="Installed">Service exists.</param>
/// <param name="Running">Current state is SERVICE_RUNNING.</param>
/// <param name="ProcessId">Hosting process id when running, else null.</param>
/// <param name="Detail">Why the state could not be read, if so.</param>
internal sealed record ServiceState(bool Installed, bool Running, int? ProcessId, string? Detail);

/// <summary>Read-only Service Control Manager queries (needs only SC_MANAGER_CONNECT / SERVICE_QUERY_STATUS).</summary>
internal static partial class ServiceControl
{
    /// <summary>The LUAV service name.</summary>
    public const string LuavServiceName = "LUAV";

    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ScStatusProcessInfo = 0;
    private const uint ServiceRunning = 4;
    private const int ErrorServiceDoesNotExist = 1060;

    /// <summary>Queries a service's state and process id.</summary>
    /// <param name="serviceName">Service name.</param>
    public static ServiceState Query(string serviceName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero)
        {
            return new(false, false, null, $"Cannot open the Service Control Manager (error {Marshal.GetLastPInvokeError()}).");
        }

        try
        {
            var svc = OpenServiceW(scm, serviceName, ServiceQueryStatus);
            if (svc == IntPtr.Zero)
            {
                var error = Marshal.GetLastPInvokeError();
                return error == ErrorServiceDoesNotExist
                    ? new(false, false, null, "Service is not installed.")
                    : new(false, false, null, $"Cannot open the service (error {error}).");
            }

            try
            {
                if (!QueryServiceStatusEx(svc, ScStatusProcessInfo, out var status, (uint)Marshal.SizeOf<ServiceStatusProcess>(), out _))
                {
                    return new(true, false, null, $"Cannot query the service (error {Marshal.GetLastPInvokeError()}).");
                }

                var running = status.CurrentState == ServiceRunning;
                return new(true, running, running && status.ProcessId != 0 ? (int)status.ProcessId : null, null);
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial IntPtr OpenSCManagerW(string? machine, string? database, uint access);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial IntPtr OpenServiceW(IntPtr scm, string name, uint access);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryServiceStatusEx(IntPtr service, int infoLevel, out ServiceStatusProcess status, uint size, out uint needed);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(IntPtr handle);
}