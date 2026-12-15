using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;

using LUAV.Windows.Processes;

using Microsoft.Win32.SafeHandles;

namespace LUAV.Windows.Ipc;

/// <summary>Who is on the other end of a control-pipe connection, read from the kernel, not from the client.</summary>
/// <param name="ProcessId">Client process id (GetNamedPipeClientProcessId).</param>
/// <param name="UserSid">Client token user SID, or null if the token could not be read.</param>
/// <param name="IsInteractive">Token contains INTERACTIVE (S-1-5-4).</param>
/// <param name="IsNetwork">Token contains NETWORK (S-1-5-2).</param>
/// <param name="IsAnonymous">Anonymous or guest token, or impersonation refused by the client.</param>
/// <param name="IsAdministrator">Elevated member of BUILTIN\Administrators.</param>
/// <param name="IsSystem">Token user is LocalSystem.</param>
/// <param name="SessionId">Client Windows session, if known.</param>
/// <param name="ImagePath">Client image path, if readable.</param>
public sealed record PipeCaller(
    int ProcessId,
    string? UserSid,
    bool IsInteractive,
    bool IsNetwork,
    bool IsAnonymous,
    bool IsAdministrator,
    bool IsSystem,
    int? SessionId,
    string? ImagePath)
{
    /// <summary>Short description for audit records (no secrets).</summary>
    public string Describe() => $"pid={ProcessId} sid={UserSid ?? "?"} session={SessionId?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "?"} image={ImagePath ?? "?"}";
}

/// <summary>Identifies pipe clients using kernel-provided information.</summary>
public static partial class PipeIdentity
{
    /// <summary>
    /// Identifies the client of a connected server pipe. The client token is read via identification-level
    /// impersonation only for the duration of the query. Failure to read the token yields an anonymous caller,
    /// which every role denies.
    /// </summary>
    /// <param name="pipe">Connected server pipe.</param>
    public static PipeCaller IdentifyClient(NamedPipeServerStream pipe)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        var pid = GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var clientPid) ? (int)clientPid : 0;

        string? sid = null;
        bool interactive = false, network = false, anonymous = true, admin = false, system = false;
        try
        {
            pipe.RunAsClient(() =>
            {
                using var id = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
                anonymous = id.IsAnonymous || id.IsGuest;
                sid = id.User?.Value;
                system = id.IsSystem;
                var groups = id.Groups?.Select(g => g.Value).ToHashSet(StringComparer.Ordinal) ?? [];
                interactive = groups.Contains("S-1-5-4");
                network = groups.Contains("S-1-5-2");
                admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or Win32Exception)
        {
            // Client refused impersonation (anonymous level) or the token could not be read: treat as anonymous.
            anonymous = true;
        }

        int? session = pid != 0 && ProcessIdToSessionId((uint)pid, out var s) ? (int)s : null;
        var image = pid != 0 ? ProcessInspector.ImagePathOf(pid) : null;
        return new PipeCaller(pid, sid, interactive, network, anonymous, admin, system, session, image);
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint processId, out uint sessionId);
}