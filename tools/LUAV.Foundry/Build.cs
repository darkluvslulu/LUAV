using System.Text.RegularExpressions;

namespace LUAV.Foundry;

/// <summary>Status of a Foundry step. Only <see cref="Passed"/> counts as success.</summary>
internal enum StepStatus
{
    Passed,
    Failed,
    NotRun,
    NoTests,
}

/// <summary>A compiler or MSBuild diagnostic, as printed by the build.</summary>
internal sealed record BuildDiagnostic(string Severity, string Code, string Message, string? File, int? Line, string? Project);

/// <summary>Error/warning counts for one project.</summary>
internal sealed record ProjectDiagnostics(string Project, int Errors, int Warnings);

/// <summary>Result of the build step.</summary>
internal sealed record BuildResult(
    StepStatus Status,
    IReadOnlyList<string> Targets,
    IReadOnlyList<int?> ExitCodes,
    double Seconds,
    int ErrorCount,
    int WarningCount,
    IReadOnlyList<ProjectDiagnostics> Projects,
    IReadOnlyList<BuildDiagnostic> Diagnostics,
    string? Note)
{
    public static BuildResult NotRun(string reason) => new(StepStatus.NotRun, [], [], 0, 0, 0, [], [], reason);
}

/// <summary>Parses MSBuild console output and decides build success.</summary>
internal static partial class BuildOutput
{
    // e.g. C:\x\A.cs(12,5): error CS1002: ; expected [C:\x\A.csproj]
    //      C:\x\A.csproj : error NU1101: Unable to find package X [C:\x\A.csproj]
    //      MSBUILD : error MSB1009: Project file does not exist.
    [GeneratedRegex(@"^\s*(?<file>.*?)(?:\((?<line>\d+)(?:,\d+)?(?:,\d+,\d+)?\))?\s*:\s*(?<sev>error|warning)\s+(?<code>[A-Za-z]+\d+)\s*:\s*(?<msg>.*?)(?:\s+\[(?<proj>[^\]]+)\])?\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex DiagnosticLine();

    public static IReadOnlyList<BuildDiagnostic> Parse(string output)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var list = new List<BuildDiagnostic>();
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var m = DiagnosticLine().Match(line);
            if (!m.Success || !seen.Add(line.Trim()))
            {
                continue; // MSBuild repeats diagnostics in its summary.
            }

            var file = m.Groups["file"].Value.Trim();
            var proj = m.Groups["proj"].Success ? Path.GetFileNameWithoutExtension(m.Groups["proj"].Value) : null;
            if (proj is null && file.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase))
            {
                proj = Path.GetFileNameWithoutExtension(file);
            }

            list.Add(new BuildDiagnostic(
                m.Groups["sev"].Value,
                m.Groups["code"].Value,
                m.Groups["msg"].Value,
                file.Length == 0 ? null : file,
                m.Groups["line"].Success ? int.Parse(m.Groups["line"].Value, System.Globalization.CultureInfo.InvariantCulture) : null,
                proj));
        }

        return list;
    }

    /// <summary>
    /// A build passes only if every invocation exited 0, none timed out, and no error diagnostic was printed.
    /// A non-zero exit with no parsed error is still a failure (reported as unparsed).
    /// </summary>
    public static BuildResult Evaluate(IReadOnlyList<string> targets, IReadOnlyList<ProcessOutcome> runs)
    {
        var diagnostics = runs.SelectMany(r => Parse(r.Output)).ToList();
        var errors = diagnostics.Count(d => d.Severity == "error");
        var warnings = diagnostics.Count(d => d.Severity == "warning");
        var projects = diagnostics
            .GroupBy(d => d.Project ?? "(solution)", StringComparer.OrdinalIgnoreCase)
            .Select(g => new ProjectDiagnostics(g.Key, g.Count(d => d.Severity == "error"), g.Count(d => d.Severity == "warning")))
            .OrderByDescending(p => p.Errors).ThenBy(p => p.Project, StringComparer.Ordinal)
            .ToList();

        string? note = null;
        var ok = runs.Count > 0 && runs.All(r => r.ExitCode == 0) && errors == 0;
        if (runs.Count == 0)
        {
            note = "No build was executed.";
        }
        else if (runs.Any(r => r.StartError is not null))
        {
            note = "dotnet could not be started: " + runs.First(r => r.StartError is not null).StartError;
        }
        else if (runs.Any(r => r.TimedOut))
        {
            note = "Build timed out and was killed.";
        }
        else if (!ok && errors == 0)
        {
            var tail = string.Join('\n', runs.First(r => r.ExitCode != 0).Output.Split('\n').TakeLast(15));
            note = "Build exited non-zero without a parseable error. Output tail:\n" + tail;
        }
        else if (runs.All(r => r.ExitCode == 0) && errors > 0)
        {
            note = "Exit code 0 but error diagnostics were printed; treated as failed.";
        }

        return new BuildResult(
            ok ? StepStatus.Passed : StepStatus.Failed,
            targets,
            [.. runs.Select(r => r.ExitCode)],
            runs.Sum(r => r.Seconds),
            errors,
            warnings,
            projects,
            diagnostics.Take(200).ToList(),
            note);
    }
}