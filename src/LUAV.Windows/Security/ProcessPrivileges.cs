using System.Security.Principal;

namespace LUAV.Windows.Security;

/// <summary>Queries the privileges of the current process.</summary>
public static class ProcessPrivileges
{
    /// <summary>True when the current process token is a member of BUILTIN\Administrators with elevation in effect.</summary>
    public static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>True when the process runs as LocalSystem.</summary>
    public static bool IsLocalSystem()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;
    }
}