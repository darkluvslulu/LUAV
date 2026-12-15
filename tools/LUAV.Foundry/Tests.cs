using System.Globalization;
using System.Xml.Linq;

namespace LUAV.Foundry;

/// <summary>One failed test.</summary>
internal sealed record TestFailure(string Test, string Message);

/// <summary>Result of one test assembly.</summary>
internal sealed record TestSuiteResult(
    string Project,
    bool Affected,
    StepStatus Status,
    int Total,
    int Passed,
    int Failed,
    int Skipped,
    int Errors,
    double Seconds,
    IReadOnlyList<TestFailure> Failures,
    string? Note);

/// <summary>Result of the test step.</summary>
internal sealed record TestResult(StepStatus Status, string? Category, IReadOnlyList<TestSuiteResult> Suites)
{
    public int Total => Suites.Sum(s => s.Total);

    public int Passed => Suites.Sum(s => s.Passed);

    public int Failed => Suites.Sum(s => s.Failed + s.Errors);

    public int Skipped => Suites.Sum(s => s.Skipped);

    public double Seconds => Suites.Sum(s => s.Seconds);

    public static TestResult NotRun() => new(StepStatus.NotRun, null, []);

    public static TestResult Combine(string? category, IReadOnlyList<TestSuiteResult> suites)
    {
        var status = suites.Count == 0 || suites.All(s => s.Status == StepStatus.NoTests) ? StepStatus.NoTests
            : suites.Any(s => s.Status is StepStatus.Failed or StepStatus.NotRun) ? StepStatus.Failed
            : StepStatus.Passed;
        return new TestResult(status, category, suites);
    }
}

/// <summary>Test categories, applied as xUnit traits (<c>Category=...</c>).</summary>
internal static class TestCategories
{
    public static readonly string[] All = ["Unit", "Integration", "Security", "Performance", "Regression"];
}

/// <summary>Runs xUnit v3 test executables and parses their xUnit XML results.</summary>
internal static class TestRunner
{
    public static string ExecutablePath(string root, ProjectInfo project, string configuration) =>
        Path.Combine(root, project.Directory, "bin", configuration, project.TargetFramework, project.Name + ".exe");

    public static async Task<TestSuiteResult> RunAsync(string root, ProjectInfo project, string configuration, string? category, string resultsDir, CancellationToken ct)
    {
        var exe = ExecutablePath(root, project, configuration);
        if (!File.Exists(exe))
        {
            return new TestSuiteResult(project.Name, true, StepStatus.Failed, 0, 0, 0, 0, 0, 0, [], $"Test executable not found: {exe}");
        }

        Directory.CreateDirectory(resultsDir);
        var xml = Path.Combine(resultsDir, project.Name + ".xml");
        File.Delete(xml);
        List<string> args = ["-noLogo", "-noColor", "-result-xml", xml];
        if (category is not null)
        {
            args.Add("-trait");
            args.Add("Category=" + category);
        }

        var run = await ProcessRunner.RunAsync(exe, args, root, TimeSpan.FromMinutes(15), echo: false, ct).ConfigureAwait(false);
        if (!File.Exists(xml))
        {
            var tail = string.Join('\n', run.Output.Split('\n').TakeLast(15));
            return new TestSuiteResult(project.Name, true, StepStatus.Failed, 0, 0, 0, 0, 0, run.Seconds, [],
                $"No result file (exit {run.ExitCode?.ToString(CultureInfo.InvariantCulture) ?? "none"}{(run.TimedOut ? ", timed out" : string.Empty)}). Output tail:\n{tail}");
        }

        return Parse(project.Name, await File.ReadAllTextAsync(xml, ct).ConfigureAwait(false), run.ExitCode);
    }

    /// <summary>Parses xUnit XML (v2/v3 schema). Assembly-level errors (e.g. fixture failures) count as failures.</summary>
    public static TestSuiteResult Parse(string project, string xml, int? exitCode)
    {
        var doc = XDocument.Parse(xml);
        var assemblies = doc.Descendants("assembly").ToList();
        int Sum(string attr) => assemblies.Sum(a => int.Parse((string?)a.Attribute(attr) ?? "0", CultureInfo.InvariantCulture));
        var seconds = assemblies.Sum(a => double.Parse((string?)a.Attribute("time") ?? "0", CultureInfo.InvariantCulture));
        var failures = doc.Descendants("test")
            .Where(t => (string?)t.Attribute("result") == "Fail")
            .Select(t => new TestFailure(
                (string?)t.Attribute("name") ?? "?",
                Truncate(t.Element("failure")?.Element("message")?.Value ?? string.Empty, 2000)))
            .ToList();
        failures.AddRange(doc.Descendants("error").Select(e => new TestFailure(
            (string?)e.Attribute("name") ?? (string?)e.Attribute("type") ?? "assembly error",
            Truncate(e.Element("failure")?.Element("message")?.Value ?? string.Empty, 2000))));

        int total = Sum("total"), passed = Sum("passed"), failed = Sum("failed"), skipped = Sum("skipped"), errors = Sum("errors");
        var status = failed + errors > 0 || (exitCode is not 0) ? StepStatus.Failed
            : total == 0 ? StepStatus.NoTests
            : StepStatus.Passed;
        var note = status == StepStatus.Failed && failed + errors == 0 ? $"Runner exited {exitCode?.ToString(CultureInfo.InvariantCulture) ?? "abnormally"} with no recorded test failure." : null;
        return new TestSuiteResult(project, true, status, total, passed, failed, skipped, errors, seconds, failures, note);
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}