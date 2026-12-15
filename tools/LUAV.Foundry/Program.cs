// LUAV Foundry (M2): runs the quality gates and records each outcome separately.
// Usage: dotnet run --project tools/LUAV.Foundry -- <build|test|format|audit|verify>
using System.Diagnostics;
using System.Text.Json;

using LUAV.Foundry;

var command = args.Length == 1 ? args[0] : string.Empty;
var gates = GateCatalog.For(command);
if (gates.Count == 0)
{
    Console.Error.WriteLine("usage: LUAV.Foundry <build|test|format|audit|verify>");
    return 2;
}

var root = Repository.FindRoot(AppContext.BaseDirectory) ?? Repository.FindRoot(Environment.CurrentDirectory);
if (root is null)
{
    Console.Error.WriteLine("LUAV.slnx not found above the current or tool directory.");
    return 2;
}

var started = DateTimeOffset.UtcNow;
var results = new List<GateResult>();
var failed = false;
foreach (var gate in gates)
{
    if (failed)
    {
        results.Add(new GateResult(gate.Name, GateStatus.NotRun, null, 0, string.Join(' ', gate.Arguments)));
        continue;
    }

    Console.WriteLine($"── {gate.Name}: dotnet {string.Join(' ', gate.Arguments)}");
    var result = await Runner.RunAsync(gate, root).ConfigureAwait(false);
    results.Add(result);
    failed = result.Status != GateStatus.Passed;
}

var run = new FoundryRun(
    started,
    await Runner.GitCommitAsync(root).ConfigureAwait(false),
    results,
    ApplicationStartup: "NotEvaluated",
    RuntimeHealth: "NotEvaluated",
    ProtectionCapability: "NotEvaluated (requires a running service and IPC, M3+)");

var historyDir = Path.Combine(root, ".foundry", "history");
Directory.CreateDirectory(historyDir);
var file = Path.Combine(historyDir, $"{started:yyyyMMdd-HHmmss}-{command}.json");
await File.WriteAllTextAsync(file, JsonSerializer.Serialize(run, FoundryJson.Default.FoundryRun)).ConfigureAwait(false);

Console.WriteLine();
foreach (var r in results)
{
    Console.WriteLine($"{r.Name,-8} {r.Status,-7} {(r.ExitCode is { } c ? $"exit {c}" : "-"),-8} {r.Seconds,6:F1}s");
}

Console.WriteLine($"startup  {run.ApplicationStartup}");
Console.WriteLine($"runtime  {run.RuntimeHealth}");
Console.WriteLine($"protect  {run.ProtectionCapability}");
Console.WriteLine($"record   {Path.GetRelativePath(root, file)}");
return results.All(r => r.Status == GateStatus.Passed) ? 0 : 1;