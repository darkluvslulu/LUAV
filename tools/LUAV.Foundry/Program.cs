// LUAV Foundry: continuous engineering verification.
// Usage: see Usage below, or docs/development/FOUNDRY.md.
using System.Globalization;
using System.Text.Json;

using LUAV.Foundry;

const string Usage = """
usage: LUAV.Foundry <command> [options]
  cycle     detect changes, build affected projects, run tests, launch and check the service, record
  watch     run a cycle whenever watched sources change (Ctrl+C to stop)
  changes   show changed files and affected projects since the last successful build
  report    regenerate .foundry/report.html from recorded cycles
  lkg       show the last known-good build
  build | test | format | audit | verify   fixed quality gates (used by CI)
options for cycle/watch:
  --force             run even if nothing changed since the last cycle
  --all               treat every project as affected
  --category <name>   run only tests with trait Category=<name> (Unit, Integration, Security, Performance, Regression)
  --no-runtime        skip launching the service
  --observe <seconds> runtime observation window after first health report (default 15)
""";

if (args.Length == 0)
{
    Console.Error.WriteLine(Usage);
    return 2;
}

var root = Repository.FindRoot(Environment.CurrentDirectory) ?? Repository.FindRoot(AppContext.BaseDirectory);
if (root is null)
{
    Console.Error.WriteLine("LUAV.slnx not found above the current or tool directory.");
    return 2;
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

var command = args[0];
var cycle = new Cycle(root);
switch (command)
{
    case "cycle":
    case "watch":
        {
            var options = ParseOptions(args.Skip(1).ToList());
            if (options is null)
            {
                Console.Error.WriteLine(Usage);
                return 2;
            }

            WarnIfSelfBuild(root);
            if (command == "cycle")
            {
                return await RunCycleAsync(cycle, options, root, cts.Token).ConfigureAwait(false);
            }

            await Watcher.RunAsync(root, () => RunCycleAsync(cycle, options with { Force = false }, root, cts.Token), cts.Token).ConfigureAwait(false);
            return 0;
        }

    case "changes":
        {
            var (changes, affected, graph, _) = cycle.DetectChanges(all: false);
            if (changes.Initial)
            {
                Console.WriteLine("No successful build recorded yet: every project is affected.");
            }

            foreach (var p in changes.Added)
            {
                Console.WriteLine($"  added     {p}");
            }

            foreach (var p in changes.Modified)
            {
                Console.WriteLine($"  modified  {p}");
            }

            foreach (var p in changes.Deleted)
            {
                Console.WriteLine($"  deleted   {p}");
            }

            Console.WriteLine(affected.All ? "affected: all projects" : $"affected: {(affected.Projects.Count == 0 ? "none" : string.Join(", ", affected.Projects))}");
            if (!affected.All && affected.Projects.Count > 0)
            {
                Console.WriteLine($"build roots: {string.Join(", ", graph.BuildRoots(affected))}");
            }

            return 0;
        }

    case "report":
        Console.WriteLine(WriteReport(cycle, root));
        return 0;

    case "lkg":
        {
            var lkg = cycle.Lkg.Current();
            Console.WriteLine(lkg is null ? "No last known-good build recorded." : JsonSerializer.Serialize(lkg, FoundryJson.Default.LkgEntry));
            return 0;
        }

    default:
        return await Gates.RunAsync(command, root).ConfigureAwait(false);
}

static CycleOptions? ParseOptions(List<string> a)
{
    var o = new CycleOptions("Release", null, false, false, false, TimeSpan.FromSeconds(15));
    for (var i = 0; i < a.Count; i++)
    {
        switch (a[i])
        {
            case "--force":
                o = o with { Force = true };
                break;
            case "--all":
                o = o with { All = true, Force = true };
                break;
            case "--no-runtime":
                o = o with { SkipRuntime = true };
                break;
            case "--category" when i + 1 < a.Count && TestCategories.All.Contains(a[i + 1], StringComparer.Ordinal):
                o = o with { Category = a[++i] };
                break;
            case "--observe" when i + 1 < a.Count && int.TryParse(a[i + 1], NumberStyles.None, CultureInfo.InvariantCulture, out var s) && s is >= 5 and <= 600:
                o = o with { Observe = TimeSpan.FromSeconds(s) };
                i++;
                break;
            default:
                return null;
        }
    }

    return o;
}

static async Task<int> RunCycleAsync(Cycle cycle, CycleOptions options, string root, CancellationToken ct)
{
    var record = await cycle.RunAsync(options, ct).ConfigureAwait(false);
    if (record is null)
    {
        Console.WriteLine("No source changes since the last cycle (use --force to run anyway).");
        return 0;
    }

    Console.WriteLine();
    Console.WriteLine($"verdict   {record.Verdict}   ({record.Revision}, {record.Seconds:F1}s)");
    foreach (var f in record.FailedChecks)
    {
        Console.WriteLine($"  FAIL    {f}");
    }

    foreach (var r in record.Regressions)
    {
        Console.WriteLine($"  REGRESS {r.Metric} = {r.Value} (baseline {r.Baseline}; {r.Rule})");
    }

    foreach (var m in record.Metrics)
    {
        Console.WriteLine($"  metric  {m.Name} = {m.Value} {m.Unit}");
    }

    Console.WriteLine(record.PromotedToLastKnownGood is null
        ? $"lkg       unchanged ({cycle.Lkg.Current()?.Revision ?? "none"})"
        : $"lkg       promoted -> {Path.GetRelativePath(root, record.PromotedToLastKnownGood)}");
    Console.WriteLine($"record    .foundry/history/{record.Id}.json");
    Console.WriteLine($"report    {Path.GetRelativePath(root, WriteReport(cycle, root))}");
    return record.Verdict == Verdicts.Verified ? 0 : 1;
}

static string WriteReport(Cycle cycle, string root)
{
    var (records, unreadable) = cycle.History.Load();
    var path = Path.Combine(root, ".foundry", "report.html");
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    File.WriteAllText(path, Report.Render(records, cycle.Lkg.Current(), unreadable, DateTimeOffset.UtcNow));
    return path;
}

static void WarnIfSelfBuild(string root)
{
    var own = Path.GetFullPath(Path.Combine(root, "tools", "LUAV.Foundry", "bin"));
    if (AppContext.BaseDirectory.StartsWith(own, StringComparison.OrdinalIgnoreCase))
    {
        Console.WriteLine("note: Foundry is running from its own build output; changes to tools/LUAV.Foundry cannot be rebuilt while it runs. Use tools/foundry.ps1.");
    }
}