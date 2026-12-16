using LUAV.Contracts.Ipc;
using LUAV.Windows.Ipc;

namespace LUAV.Service.Ipc;

/// <summary>Roles required by commands (SERVICE_AND_IPC.md).</summary>
internal enum IpcRole
{
    /// <summary>Any interactive, authenticated local user: status and health.</summary>
    Read,

    /// <summary>Elevated administrator: actions such as starting a scan.</summary>
    Operate,

    /// <summary>Elevated administrator with explicit confirmation: settings, restore, policy.</summary>
    Administer,
}

/// <summary>Outcome of an authorisation check.</summary>
/// <param name="Allowed">Whether the caller may proceed.</param>
/// <param name="Reason">Why not (for the audit log; the client receives a generic message).</param>
internal readonly record struct IpcDecision(bool Allowed, string? Reason)
{
    public static IpcDecision Allow => new(true, null);

    public static IpcDecision Deny(string reason) => new(false, reason);
}

/// <summary>Maps commands to roles and decides from kernel-provided caller identity only.</summary>
internal static class IpcAuthorizer
{
    /// <summary>The role each command requires. A command missing here is never executed.</summary>
    public static IpcRole? RequiredRole(IpcCommand command) => command switch
    {
        IpcCommand.GetHealth => IpcRole.Read,
        IpcCommand.GetSensors => IpcRole.Read,
        IpcCommand.GetSettings => IpcRole.Read,
        _ => null,
    };

    /// <summary>Decides whether <paramref name="caller"/> holds <paramref name="role"/>.</summary>
    public static IpcDecision Authorize(PipeCaller caller, IpcRole role)
    {
        ArgumentNullException.ThrowIfNull(caller);
        if (caller.IsNetwork)
        {
            return IpcDecision.Deny("network logon");
        }

        if (caller.IsAnonymous || caller.UserSid is null)
        {
            return IpcDecision.Deny("anonymous or unidentified caller");
        }

        var privileged = caller.IsAdministrator || caller.IsSystem;
        return role switch
        {
            IpcRole.Read when caller.IsInteractive || privileged => IpcDecision.Allow,
            IpcRole.Read => IpcDecision.Deny("not an interactive user"),
            IpcRole.Operate when privileged => IpcDecision.Allow,
            IpcRole.Operate => IpcDecision.Deny("requires an elevated administrator"),
            IpcRole.Administer => IpcDecision.Deny("administer commands are not enabled in this build"),
            _ => IpcDecision.Deny("unknown role"),
        };
    }
}