using System.Runtime.InteropServices;

namespace LUAV.Windows.Security;

/// <summary>Reads the current process's protection level (PPL), a real check rather than an assumption.</summary>
public static partial class ProcessProtection
{
    private const int ProcessProtectionLevelInfo = 7;
    private const uint ProtectionLevelNone = 0xFFFFFFFE;

    /// <summary>
    /// True if the current process runs as a protected process (light); false if not; null if Windows did not
    /// answer (pre-Windows 8.1).
    /// </summary>
    public static bool? IsCurrentProcessProtected()
    {
        uint level = 0;
        return GetProcessInformation(GetCurrentProcess(), ProcessProtectionLevelInfo, ref level, sizeof(uint))
            ? level != ProtectionLevelNone
            : null;
    }

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial IntPtr GetCurrentProcess();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessInformation(IntPtr process, int infoClass, ref uint info, uint size);
}