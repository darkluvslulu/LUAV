using System.Security.Cryptography;
using System.Xml.Linq;

namespace LUAV.Foundry;

/// <summary>Content hashes of the source files Foundry watches, keyed by repository-relative path ('/' separators).</summary>
internal sealed record SourceSnapshot(Dictionary<string, string> Files);

/// <summary>Difference between two snapshots.</summary>
internal sealed record ChangeSet(bool Initial, IReadOnlyList<string> Added, IReadOnlyList<string> Modified, IReadOnlyList<string> Deleted)
{
    public IEnumerable<string> All => Added.Concat(Modified).Concat(Deleted);

    public bool Any => Initial || Added.Count + Modified.Count + Deleted.Count > 0;
}

/// <summary>Detects source changes by content hash (timestamps alone miss reverts and touch-only saves).</summary>
internal static class ChangeDetector
{
    private static readonly string[] SourceRoots = ["src", "tests", "tools"];

    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".csproj", ".props", ".targets", ".axaml", ".json", ".manifest", ".resx", ".xml", ".ps1",
    };

    private static readonly string[] RootFiles = ["LUAV.slnx", "Directory.Build.props", "Directory.Packages.props", "global.json", ".editorconfig"];

    public static SourceSnapshot Capture(string root)
    {
        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in RootFiles)
        {
            var full = Path.Combine(root, name);
            if (File.Exists(full))
            {
                files[name] = Hash(full);
            }
        }

        foreach (var dir in SourceRoots.Select(d => Path.Combine(root, d)).Where(Directory.Exists))
        {
            foreach (var file in Enumerate(dir))
            {
                files[Relative(root, file)] = Hash(file);
            }
        }

        return new SourceSnapshot(files);
    }

    public static ChangeSet Diff(SourceSnapshot? previous, SourceSnapshot current)
    {
        if (previous is null)
        {
            return new ChangeSet(true, [.. current.Files.Keys.Order(StringComparer.Ordinal)], [], []);
        }

        var added = current.Files.Keys.Where(k => !previous.Files.ContainsKey(k)).Order(StringComparer.Ordinal).ToList();
        var deleted = previous.Files.Keys.Where(k => !current.Files.ContainsKey(k)).Order(StringComparer.Ordinal).ToList();
        var modified = current.Files
            .Where(kv => previous.Files.TryGetValue(kv.Key, out var old) && !string.Equals(old, kv.Value, StringComparison.Ordinal))
            .Select(kv => kv.Key).Order(StringComparer.Ordinal).ToList();
        return new ChangeSet(false, added, modified, deleted);
    }

    public static string Relative(string root, string path) => Path.GetRelativePath(root, path).Replace('\\', '/');

    internal static bool IsBuildOutput(string relativePath) =>
        relativePath.Split('/').Any(s => s.Equals("bin", StringComparison.OrdinalIgnoreCase) || s.Equals("obj", StringComparison.OrdinalIgnoreCase));

    internal static bool IsWatched(string relativePath) =>
        !IsBuildOutput(relativePath) &&
        (RootFiles.Contains(relativePath, StringComparer.OrdinalIgnoreCase) ||
         (SourceRoots.Any(r => relativePath.StartsWith(r + "/", StringComparison.OrdinalIgnoreCase)) && Extensions.Contains(Path.GetExtension(relativePath))));

    private static IEnumerable<string> Enumerate(string dir)
    {
        foreach (var file in Directory.EnumerateFiles(dir))
        {
            if (Extensions.Contains(Path.GetExtension(file)))
            {
                yield return file;
            }
        }

        foreach (var sub in Directory.EnumerateDirectories(dir))
        {
            var name = Path.GetFileName(sub);
            if (name.Equals("bin", StringComparison.OrdinalIgnoreCase) || name.Equals("obj", StringComparison.OrdinalIgnoreCase) ||
                (new DirectoryInfo(sub).Attributes & FileAttributes.ReparsePoint) != 0)
            {
                continue;
            }

            foreach (var f in Enumerate(sub))
            {
                yield return f;
            }
        }
    }

    private static string Hash(string file)
    {
        using var s = File.OpenRead(file);
        return Convert.ToHexStringLower(SHA256.HashData(s));
    }
}

/// <summary>One project in the solution, read from its .csproj.</summary>
internal sealed record ProjectInfo(string Name, string Directory, string ProjectFile, bool IsTest, string TargetFramework, IReadOnlyList<string> References);

/// <summary>Result of mapping changed files to projects.</summary>
/// <param name="All">A change outside any project (solution, shared props, global.json) affects everything.</param>
/// <param name="Projects">Changed projects plus everything that depends on them, transitively.</param>
internal sealed record AffectedSet(bool All, IReadOnlyList<string> Projects);

/// <summary>Project reference graph, used to find what a change affects.</summary>
internal sealed class ProjectGraph
{
    private static readonly string[] SourceDirs = ["src", "tests", "tools"];

    private ProjectGraph(IReadOnlyDictionary<string, ProjectInfo> projects) => Projects = projects;

    public IReadOnlyDictionary<string, ProjectInfo> Projects { get; }

    public static ProjectGraph Load(string root)
    {
        var projects = new Dictionary<string, ProjectInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var top in SourceDirs.Select(d => Path.Combine(root, d)).Where(System.IO.Directory.Exists))
        {
            foreach (var file in System.IO.Directory.EnumerateFiles(top, "*.csproj", SearchOption.AllDirectories))
            {
                var rel = ChangeDetector.Relative(root, file);
                if (ChangeDetector.IsBuildOutput(rel))
                {
                    continue;
                }

                var doc = XDocument.Load(file);
                var dir = Path.GetDirectoryName(file)!;
                var refs = doc.Descendants("ProjectReference")
                    .Select(e => (string?)e.Attribute("Include"))
                    .Where(i => i is not null)
                    .Select(i => Path.GetFileNameWithoutExtension(i!.Replace('\\', Path.DirectorySeparatorChar)))
                    .ToList();
                var tfm = doc.Descendants("TargetFramework").Select(e => e.Value.Trim()).FirstOrDefault() ?? "net10.0";
                var name = Path.GetFileNameWithoutExtension(file);
                projects[name] = new ProjectInfo(name, ChangeDetector.Relative(root, dir), rel, rel.StartsWith("tests/", StringComparison.Ordinal), tfm, refs);
            }
        }

        return new ProjectGraph(projects);
    }

    /// <summary>Owning project of a repository-relative path: the project whose directory is the longest prefix.</summary>
    public ProjectInfo? Owner(string relativePath) =>
        Projects.Values
            .Where(p => relativePath.StartsWith(p.Directory + "/", StringComparison.OrdinalIgnoreCase))
            .MaxBy(p => p.Directory.Length);

    public AffectedSet Affected(IEnumerable<string> changedPaths)
    {
        var direct = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in changedPaths)
        {
            var owner = Owner(path);
            if (owner is null)
            {
                return new AffectedSet(true, [.. Projects.Keys.Order(StringComparer.Ordinal)]);
            }

            direct.Add(owner.Name);
        }

        // Reverse edges: who references whom.
        var dependents = Projects.Values
            .SelectMany(p => p.References.Select(r => (Dependency: r, Dependent: p.Name)))
            .ToLookup(x => x.Dependency, x => x.Dependent, StringComparer.OrdinalIgnoreCase);
        var result = new HashSet<string>(direct, StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<string>(direct);
        while (queue.TryDequeue(out var current))
        {
            foreach (var d in dependents[current])
            {
                if (result.Add(d))
                {
                    queue.Enqueue(d);
                }
            }
        }

        return new AffectedSet(false, [.. result.Order(StringComparer.Ordinal)]);
    }

    /// <summary>
    /// Minimal set of projects to build so every affected project is built: affected projects that no other
    /// affected project references (MSBuild builds their references incrementally).
    /// </summary>
    public IReadOnlyList<string> BuildRoots(AffectedSet affected)
    {
        var set = new HashSet<string>(affected.Projects, StringComparer.OrdinalIgnoreCase);
        var referenced = set.SelectMany(p => Projects[p].References).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return [.. set.Where(p => !referenced.Contains(p)).Order(StringComparer.Ordinal)];
    }
}