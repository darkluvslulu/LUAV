using System.Text.Json;

namespace LUAV.Foundry;

/// <summary>
/// Preserves copies of verified builds. Only <see cref="Promote"/> changes the pointer, and the cycle calls it
/// only for a verified cycle, so a failed build can never replace the last known-good one. The pointer is
/// written to a temp file and moved into place, so a crash mid-write leaves the previous pointer intact.
/// These copies are for rollback and comparison; Foundry never installs or deploys them.
/// </summary>
internal sealed class LastKnownGoodStore(string directory, int keep = 3)
{
    private string PointerPath => Path.Combine(directory, "current.json");

    public LkgEntry? Current()
    {
        try
        {
            return File.Exists(PointerPath) ? JsonSerializer.Deserialize(File.ReadAllText(PointerPath), FoundryJson.Default.LkgEntry) : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Copies each artifact directory into a new LKG folder, then repoints <c>current.json</c>.</summary>
    public LkgEntry Promote(string revision, string cycleId, DateTimeOffset verifiedAt, IReadOnlyDictionary<string, string> artifacts)
    {
        var target = Path.Combine(directory, cycleId);
        foreach (var (name, source) in artifacts)
        {
            if (!Directory.Exists(source))
            {
                throw new DirectoryNotFoundException($"Artifact '{name}' not found at {source}; nothing promoted.");
            }

            CopyDirectory(source, Path.Combine(target, name));
        }

        var entry = new LkgEntry(revision, verifiedAt, cycleId, target);
        var temp = PointerPath + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(entry, FoundryJson.Default.LkgEntry));
        File.Move(temp, PointerPath, overwrite: true);
        Prune(entry);
        return entry;
    }

    private void Prune(LkgEntry current)
    {
        var old = new DirectoryInfo(directory).EnumerateDirectories()
            .Where(d => !string.Equals(d.FullName, Path.GetFullPath(current.Directory), StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(d => d.Name, StringComparer.Ordinal)
            .Skip(keep - 1);
        foreach (var d in old)
        {
            d.Delete(recursive: true);
        }
    }

    private static void CopyDirectory(string source, string destination)
    {
        Directory.CreateDirectory(destination);
        foreach (var file in Directory.EnumerateFiles(source))
        {
            File.Copy(file, Path.Combine(destination, Path.GetFileName(file)), overwrite: true);
        }

        foreach (var sub in Directory.EnumerateDirectories(source))
        {
            CopyDirectory(sub, Path.Combine(destination, Path.GetFileName(sub)));
        }
    }
}