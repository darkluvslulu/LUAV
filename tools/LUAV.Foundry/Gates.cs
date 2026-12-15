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
    public static readonly Gate Restore = new("restore", ["restore", "LUAV.slnx"]);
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