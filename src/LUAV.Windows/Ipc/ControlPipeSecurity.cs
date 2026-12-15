using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace LUAV.Windows.Ipc;

/// <summary>
/// Access control for the LUAV control pipe (SERVICE_AND_IPC.md). Network and anonymous callers are denied
/// outright; interactive users may read/write (send requests) but cannot create pipe instances, so an
/// unprivileged process cannot add a rogue instance to the service's pipe. The creating account gets full
/// control so the server can create further instances (SYSTEM when installed as a service).
/// </summary>
public static class ControlPipeSecurity
{
    /// <summary>Builds the pipe DACL for the current process identity.</summary>
    public static PipeSecurity Create()
    {
        using var self = WindowsIdentity.GetCurrent();
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(Sid(WellKnownSidType.NetworkSid), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(Sid(WellKnownSidType.AnonymousSid), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(Sid(WellKnownSidType.LocalSystemSid), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(Sid(WellKnownSidType.BuiltinAdministratorsSid), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(Sid(WellKnownSidType.InteractiveSid), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        if (self.User is { } user && !user.IsWellKnown(WellKnownSidType.LocalSystemSid))
        {
            // Development (console) host: the creating user needs CreateNewInstance for the next listening instance.
            security.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.FullControl, AccessControlType.Allow));
        }

        return security;
    }

    private static SecurityIdentifier Sid(WellKnownSidType type) => new(type, null);
}