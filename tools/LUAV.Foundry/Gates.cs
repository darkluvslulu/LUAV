namespace LUAV.Foundry;

/// <summary>Outcome of one gate. NotRun is never reported as Passed.</summary>
internal enum GateStatus
{
    Passed,
    Failed,
    NotRun,
}

/// <summary>A quality gate: a named dotnet command. <paramref name="FailIfOutputContains"/> catches tools that exit 0 on findings.</summary>
internal sealed record Gate(string Name, IReadOnlyList<string> Arguments, string? FailIfOutputContains = null);

/// <summary>Result of one gate run.</summary>
internal sealed record GateResult(string Name, GateStatus Status, int? ExitCode, double Seconds, string Command);

/// <summary>
/// A Foundry run. Build/test/format/audit success says nothing about protection: that is reported
/// separately and is NotEvaluated until Foundry can query a running service (M3+).
/// </summary>
internal sealed record FoundryRun(
    DateTimeOffset StartedAt,
    string Commit,
    IReadOnlyList<GateResult> Gates,
    string ApplicationStartup,
    string RuntimeHealth,
    string ProtectionCapability);

/// <summary>The gate catalogue. Commands are fixed; nothing user-supplied is executed.</summary>
internal static class GateCatalog
{
    public static readonly Gate Restore = new("restore", ["restore", "LUAV.slnx", "--locked-mode"]);
    public static readonly Gate Build = new("build", ["build", "LUAV.slnx", "-c", "Release", "--no-restore"]);
    public static readonly Gate Test = new("test", ["test", "--solution", "LUAV.slnx", "-c", "Release", "--no-build"]);
    public static readonly Gate Format = new("format", ["format", "LUAV.slnx", "--verify-no-changes", "--no-restore"]);
    public static readonly Gate Audit = new("audit", ["list", "LUAV.slnx", "package", "--vulnerable", "--include-transitive"], FailIfOutputContains: "has the following vulnerable packages");

    public static IReadOnlyList<Gate> For(string command) => command switch
    {
        "build" => [Restore, Build],
        "test" => [Restore, Build, Test],
        "format" => [Format],
        "audit" => [Audit],
        "verify" => [Restore, Build, Test, Format, Audit],
        _ => [],
    };
}
/// <summary>Runs a fixed gate sequence (CI entry point) and records it.</summary>
internal static class Gates
{
    public static async Task<int> RunAsync(string command, string root)
    {
        var gates = GateCatalog.For(command);
        if (gates.Count == 0)
        {
            Console.Error.WriteLine($"unknown command '{command}'");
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
            ApplicationStartup: "NotEvaluated (use 'cycle')",
            RuntimeHealth: "NotEvaluated (use 'cycle')",
            ProtectionCapability: "NotEvaluated");

        var historyDir = Path.Combine(root, ".foundry", "history");
        Directory.CreateDirectory(historyDir);
        var file = Path.Combine(historyDir, $"gates-{started:yyyyMMdd-HHmmss}-{command}.json");
        await File.WriteAllTextAsync(file, System.Text.Json.JsonSerializer.Serialize(run, FoundryJson.Default.FoundryRun)).ConfigureAwait(false);

        Console.WriteLine();
        foreach (var r in results)
        {
            Console.WriteLine($"{r.Name,-8} {r.Status,-7} {(r.ExitCode is { } c ? $"exit {c}" : "-"),-8} {r.Seconds,6:F1}s");
        }

        Console.WriteLine($"record   {Path.GetRelativePath(root, file)}");
        return results.All(r => r.Status == GateStatus.Passed) ? 0 : 1;
    }
}