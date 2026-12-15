using LUAV.Core.Health;
using LUAV.Domain.Health;
using LUAV.Windows.Security;

namespace LUAV.Service.Hosting;

/// <summary>Reports whether the data directory is restricted to SYSTEM and Administrators.</summary>
internal sealed class DataDirectoryHealth(string path, (bool Hardened, string Detail) applied) : IHealthContributor
{
    public IEnumerable<ComponentHealth> CheckHealth(DateTimeOffset now)
    {
        if (!applied.Hardened)
        {
            // Development (console) host: honest, but not a fault of the running build.
            yield return new ComponentHealth("service:data-acl", HealthStatus.Degraded, applied.Detail, now);
            yield break;
        }

        bool othersCanWrite;
        try
        {
            othersCanWrite = DirectoryHardening.OthersCanWrite(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            yield break;
        }

        if (othersCanWrite)
        {
            yield return new ComponentHealth("service:data-acl", HealthStatus.Faulted, "Data directory grants write access beyond SYSTEM and Administrators.", now);
            yield break;
        }

        // The service must still be able to use what it wrote (a damaged ACL once left the log file unreadable).
        var unreadable = UnreadableLog(Path.Combine(path, "logs"));
        yield return unreadable is null
            ? new ComponentHealth("service:data-acl", HealthStatus.Healthy, applied.Detail, now)
            : new ComponentHealth("service:data-acl", HealthStatus.Faulted, $"The service cannot open its own log file {Path.GetFileName(unreadable)}; its permissions are damaged (run tools/service.ps1 install to repair).", now);
    }

    private static string? UnreadableLog(string logs)
    {
        if (!Directory.Exists(logs))
        {
            return null;
        }

        foreach (var file in Directory.EnumerateFiles(logs, "*.clef"))
        {
            try
            {
                using var _ = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            }
            catch (UnauthorizedAccessException)
            {
                return file;
            }
            catch (IOException)
            {
                // In use in an incompatible way: not a permissions problem.
            }
        }

        return null;
    }
}