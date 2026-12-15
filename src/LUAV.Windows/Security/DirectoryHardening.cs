using System.Security.AccessControl;
using System.Security.Principal;

namespace LUAV.Windows.Security;

/// <summary>
/// Restricts a LUAV data directory to SYSTEM and Administrators (protected DACL, no inheritance from
/// %ProgramData%, which otherwise lets Users create files). Applied by the service when it runs as SYSTEM.
/// </summary>
public static class DirectoryHardening
{
    /// <summary>Creates the directory if needed and applies the protected DACL; returns what was done or why not.</summary>
    /// <param name="path">Absolute directory path.</param>
    public static (bool Hardened, string Detail) Apply(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        using var self = WindowsIdentity.GetCurrent();
        if (!self.IsSystem)
        {
            return (false, "Not running as LocalSystem (development host): data directory ACL left as inherited.");
        }

        var dir = Directory.CreateDirectory(path);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.SetOwner(admins);
        dir.SetAccessControl(security);
        return (true, "Data directory restricted to SYSTEM and Administrators.");
    }

    /// <summary>
    /// True if any principal other than SYSTEM, Administrators, CREATOR OWNER or TrustedInstaller has an allow ACE
    /// granting write/create/delete/change-permission rights on the directory.
    /// </summary>
    /// <param name="path">Existing directory.</param>
    public static bool OthersCanWrite(string path)
    {
        const FileSystemRights writeLike = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes
            | FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
            | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        var trusted = new HashSet<string>(StringComparer.Ordinal)
        {
            "S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        };
        var rules = new DirectoryInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier));
        return rules.Cast<FileSystemAccessRule>().Any(r =>
            r.AccessControlType == AccessControlType.Allow
            && (r.FileSystemRights & writeLike) != 0
            && !trusted.Contains(r.IdentityReference.Value));
    }
}