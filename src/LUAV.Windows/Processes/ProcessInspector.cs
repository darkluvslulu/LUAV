using System.Runtime.InteropServices;
using System.Security.Principal;

using LUAV.Domain.Telemetry;

using Microsoft.Win32.SafeHandles;

namespace LUAV.Windows.Processes;

/// <summary>Fields read from a live process, and how reliable they are.</summary>
/// <param name="Status">Outcome. Fields are attached only after the instance was verified.</param>
/// <param name="CreationTime">Creation time read from the process (UTC), if it could be opened.</param>
/// <param name="CommandLine">Command line, if read.</param>
/// <param name="UserSid">User SID string, if read.</param>
/// <param name="Detail">Why something is missing.</param>
/// <param name="ImagePath">Full image path in drive-letter form, if read.</param>
public sealed record ProcessInspection(EnrichmentStatus Status, DateTimeOffset? CreationTime, string? CommandLine, string? UserSid, string? Detail, string? ImagePath = null);

/// <summary>
/// Reads the command line and user of a running process with documented user-mode APIs
/// (<c>PROCESS_QUERY_LIMITED_INFORMATION</c>, <c>NtQueryInformationProcess(ProcessCommandLineInformation)</c>,
/// <c>TOKEN_QUERY</c>). Telemetry events do not carry these fields, so they are read after the event; the
/// PID may meanwhile have exited or been reused. The process's creation time is therefore compared with the
/// event's start time before AND after reading: on any mismatch nothing is attached.
/// </summary>
public static partial class ProcessInspector
{
    /// <summary>Largest accepted difference between event and process creation time.</summary>
    public static readonly TimeSpan CreationTimeTolerance = TimeSpan.FromMilliseconds(1);

    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint Synchronize = 0x00100000;
    private const uint WaitObject0 = 0;
    private const uint TokenQuery = 0x0008;
    private const int ProcessCommandLineInformation = 60;
    private const int TokenUser = 1;
    private const int ErrorAccessDenied = 5;
    private const int ErrorInvalidParameter = 87;
    private const uint StatusInfoLengthMismatch = 0xC0000004;
    private const uint StatusBufferOverflow = 0x80000005;
    private const uint StatusBufferTooSmall = 0xC0000023;

    /// <summary>Inspects process <paramref name="processId"/>, which the caller believes started at <paramref name="expectedStart"/>.</summary>
    public static ProcessInspection Inspect(int processId, DateTimeOffset expectedStart, bool readCommandLine = true)
    {
        using var handle = OpenProcess(ProcessQueryLimitedInformation | Synchronize, false, (uint)processId);
        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastPInvokeError();
            return error switch
            {
                ErrorInvalidParameter => new(EnrichmentStatus.ProcessExited, null, null, null, "Process no longer exists."),
                ErrorAccessDenied => new(EnrichmentStatus.AccessDenied, null, null, null, "Access denied opening the process."),
                _ => new(EnrichmentStatus.AccessDenied, null, null, null, $"OpenProcess failed (Win32 error {error})."),
            };
        }

        // An exited process can still be opened while anything holds a handle to it; its fields are no longer
        // meaningful (the command line lives in the torn-down address space), so report it as exited.
        if (WaitForSingleObject(handle, 0) == WaitObject0)
        {
            return new(EnrichmentStatus.ProcessExited, CreationTime(handle), null, null, "Process has exited.");
        }

        var before = CreationTime(handle);
        if (before is null)
        {
            return new(EnrichmentStatus.AccessDenied, null, null, null, "Creation time could not be read.");
        }

        if (!Matches(before.Value, expectedStart))
        {
            return new(EnrichmentStatus.IdentityMismatch, before, null, null, "PID now belongs to a different process instance.");
        }

        string? detail = null;
        string? commandLine = null;
        if (readCommandLine)
        {
            commandLine = ReadCommandLine(handle, out var cmdError);
            detail = cmdError;
        }

        var image = ReadImagePath(handle);
        var sid = ReadUserSid(handle, out var sidError);
        detail = string.Join("; ", new[] { detail, sidError }.Where(s => s is not null));

        // Re-verify: a handle keeps the process object alive, so the creation time cannot change while it is
        // open; this guards against a mistaken handle rather than reuse, and costs one call.
        if (CreationTime(handle) is not { } after || !Matches(after, expectedStart))
        {
            return new(EnrichmentStatus.IdentityMismatch, before, null, null, "Process identity changed during inspection.");
        }

        var complete = sid is not null && (!readCommandLine || commandLine is not null);
        return new(complete ? EnrichmentStatus.Complete : EnrichmentStatus.Partial, before, commandLine, sid, detail.Length == 0 ? null : detail, image);
    }

    /// <summary>True when a process creation time matches the event's start time.</summary>
    public static bool Matches(DateTimeOffset processCreation, DateTimeOffset eventStart) =>
        (processCreation - eventStart).Duration() <= CreationTimeTolerance;

    private static DateTimeOffset? CreationTime(SafeProcessHandle handle) =>
        GetProcessTimes(handle, out var creation, out _, out _, out _)
            ? new DateTimeOffset(DateTime.FromFileTimeUtc(creation), TimeSpan.Zero)
            : null;

    private static unsafe string? ReadCommandLine(SafeProcessHandle handle, out string? error)
    {
        error = null;
        var length = 0u;
        var status = NtQueryInformationProcess(handle, ProcessCommandLineInformation, null, 0, &length);
        if (status is not (StatusInfoLengthMismatch or StatusBufferOverflow or StatusBufferTooSmall) || length == 0 || length > 1 << 20)
        {
            error = $"Command line unavailable (NTSTATUS 0x{status:X8}).";
            return null;
        }

        var buffer = new byte[length];
        fixed (byte* p = buffer)
        {
            status = NtQueryInformationProcess(handle, ProcessCommandLineInformation, p, length, &length);
            if (status != 0)
            {
                error = $"Command line unavailable (NTSTATUS 0x{status:X8}).";
                return null;
            }

            // UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } followed by the characters.
            var us = (UnicodeString*)p;
            var start = (byte*)us->Buffer;
            if (us->Length == 0)
            {
                return string.Empty;
            }

            if (start < p || start + us->Length > p + buffer.Length)
            {
                error = "Command line buffer out of range.";
                return null;
            }

            return new string((char*)start, 0, us->Length / 2);
        }
    }

    /// <summary>Full image path of a running process (drive-letter form), or null if it cannot be opened or read.</summary>
    /// <param name="processId">Process id.</param>
    public static string? ImagePathOf(int processId)
    {
        using var handle = OpenProcess(ProcessQueryLimitedInformation, false, (uint)processId);
        return handle.IsInvalid ? null : ReadImagePath(handle);
    }

    private static unsafe string? ReadImagePath(SafeProcessHandle handle)
    {
        const int capacity = 32768;
        var buffer = new char[capacity];
        var size = (uint)capacity;
        fixed (char* p = buffer)
        {
            return QueryFullProcessImageNameW(handle, 0, p, ref size) ? new string(p, 0, (int)size) : null;
        }
    }

    private static unsafe string? ReadUserSid(SafeProcessHandle handle, out string? error)
    {
        error = null;
        if (!OpenProcessToken(handle, TokenQuery, out var token))
        {
            error = $"Token unavailable (Win32 error {Marshal.GetLastPInvokeError()}).";
            return null;
        }

        using (token)
        {
            GetTokenInformation(token, TokenUser, null, 0, out var needed);
            if (needed == 0 || needed > 4096)
            {
                error = "Token user unavailable.";
                return null;
            }

            var buffer = new byte[needed];
            fixed (byte* p = buffer)
            {
                if (!GetTokenInformation(token, TokenUser, p, needed, out _))
                {
                    error = $"Token user unavailable (Win32 error {Marshal.GetLastPInvokeError()}).";
                    return null;
                }

                // TOKEN_USER { SID_AND_ATTRIBUTES User { PSID Sid; DWORD Attributes; } }
                var sid = *(IntPtr*)p;
                return new SecurityIdentifier(sid).Value;
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(SafeProcessHandle process, out long creation, out long exit, out long kernel, out long user);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, char* name, ref uint size);

    [LibraryImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial uint NtQueryInformationProcess(SafeProcessHandle process, int infoClass, void* info, uint length, uint* returnLength);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetTokenInformation(SafeAccessTokenHandle token, int infoClass, void* info, uint length, out uint returnLength);
}