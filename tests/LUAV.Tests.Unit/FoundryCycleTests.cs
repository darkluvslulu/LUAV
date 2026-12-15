using LUAV.Foundry;

using TestResult = LUAV.Foundry.TestResult;

namespace LUAV.Tests.Unit;

/// <summary>Disposable directory under %TEMP%.</summary>
internal sealed class TempDir : IDisposable
{
    public TempDir() => Directory.CreateDirectory(Path);

    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "luav-foundry-" + Guid.NewGuid().ToString("N"));

    public string Write(string relative, string content)
    {
        var full = System.IO.Path.Combine(Path, relative);
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
        return full;
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Path, recursive: true);
        }
        catch (IOException)
        {
            // A build server may briefly hold files; temp cleanup is best effort.
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

public sealed class ChangeDetectionTests
{
    [Fact]
    public void Detects_added_modified_and_deleted_sources_by_content()
    {
        using var t = new TempDir();
        t.Write("src/A/A.cs", "class A {}");
        t.Write("src/A/Gone.cs", "class G {}");
        t.Write("src/A/bin/Release/ignored.cs", "x");
        var before = ChangeDetector.Capture(t.Path);
        Assert.DoesNotContain(before.Files.Keys, k => k.Contains("/bin/", StringComparison.Ordinal));

        t.Write("src/A/A.cs", "class A { int x; }");
        t.Write("src/A/New.cs", "class N {}");
        File.Delete(Path.Combine(t.Path, "src/A/Gone.cs"));
        var diff = ChangeDetector.Diff(before, ChangeDetector.Capture(t.Path));

        Assert.Equal(["src/A/New.cs"], diff.Added);
        Assert.Equal(["src/A/A.cs"], diff.Modified);
        Assert.Equal(["src/A/Gone.cs"], diff.Deleted);
    }

    [Fact]
    public void Rewriting_identical_content_is_not_a_change()
    {
        using var t = new TempDir();
        t.Write("src/A/A.cs", "class A {}");
        var before = ChangeDetector.Capture(t.Path);
        t.Write("src/A/A.cs", "class A {}");
        Assert.False(ChangeDetector.Diff(before, ChangeDetector.Capture(t.Path)).Any);
    }

    [Fact]
    public void No_previous_snapshot_is_initial()
    {
        using var t = new TempDir();
        t.Write("src/A/A.cs", "class A {}");
        Assert.True(ChangeDetector.Diff(null, ChangeDetector.Capture(t.Path)).Initial);
    }

    [Theory]
    [InlineData("src/LUAV.Core/X.cs", true)]
    [InlineData("src/LUAV.Core/obj/X.cs", false)]
    [InlineData("global.json", true)]
    [InlineData("docs/readme.md", false)]
    [InlineData("src/LUAV.Core/notes.txt", false)]
    public void Watch_filter(string path, bool watched) => Assert.Equal(watched, ChangeDetector.IsWatched(path));
}

public sealed class ProjectGraphTests
{
    private static TempDir Repo()
    {
        var t = new TempDir();
        t.Write("src/A/A.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />");
        t.Write("src/B/B.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"..\\A\\A.csproj\" /></ItemGroup></Project>");
        t.Write("src/C/C.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />");
        t.Write("tests/T/T.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0-windows</TargetFramework></PropertyGroup><ItemGroup><ProjectReference Include=\"..\\..\\src\\B\\B.csproj\" /></ItemGroup></Project>");
        return t;
    }

    [Fact]
    public void Change_affects_owner_and_transitive_dependents_only()
    {
        using var t = Repo();
        var g = ProjectGraph.Load(t.Path);
        var affected = g.Affected(["src/A/Thing.cs"]);
        Assert.False(affected.All);
        Assert.Equal(["A", "B", "T"], affected.Projects);
        Assert.Equal(["T"], g.BuildRoots(affected));
        Assert.True(g.Projects["T"].IsTest);
        Assert.Equal("net10.0-windows", g.Projects["T"].TargetFramework);
    }

    [Fact]
    public void Leaf_change_affects_only_itself()
    {
        using var t = Repo();
        var g = ProjectGraph.Load(t.Path);
        Assert.Equal(["C"], g.Affected(["src/C/C.cs"]).Projects);
    }

    [Fact]
    public void Change_outside_any_project_affects_everything()
    {
        using var t = Repo();
        Assert.True(ProjectGraph.Load(t.Path).Affected(["Directory.Build.props"]).All);
    }
}

public sealed class BuildEvaluationTests
{
    private const string FailingOutput = """
  Determining projects to restore...
C:\r\src\B\Thing.cs(12,5): error CS0103: The name 'oops' does not exist in the current context [C:\r\src\B\B.csproj]
C:\r\src\B\Thing.cs(3,1): warning CA1822: Member can be static [C:\r\src\B\B.csproj]
Build FAILED.
C:\r\src\B\Thing.cs(12,5): error CS0103: The name 'oops' does not exist in the current context [C:\r\src\B\B.csproj]
    1 Error(s)
""";

    [Fact]
    public void Parses_and_deduplicates_compiler_errors_with_project()
    {
        var d = BuildOutput.Parse(FailingOutput);
        var error = Assert.Single(d, x => x.Severity == "error");
        Assert.Equal("CS0103", error.Code);
        Assert.Equal("B", error.Project);
        Assert.Equal(12, error.Line);
        Assert.Single(d, x => x.Severity == "warning");
    }

    [Fact]
    public void Failed_build_reports_project_level_errors()
    {
        var r = BuildOutput.Evaluate(["LUAV.slnx"], [new ProcessOutcome(1, FailingOutput, 3, false, null)]);
        Assert.Equal(StepStatus.Failed, r.Status);
        Assert.Equal(1, r.ErrorCount);
        Assert.Equal("B", r.Projects[0].Project);
        Assert.Equal(1, r.Projects[0].Errors);
    }

    [Fact]
    public void Exit_zero_with_printed_errors_is_not_success()
    {
        var r = BuildOutput.Evaluate(["x"], [new ProcessOutcome(0, FailingOutput, 1, false, null)]);
        Assert.Equal(StepStatus.Failed, r.Status);
        Assert.Contains("Exit code 0", r.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void Nonzero_exit_without_parseable_error_is_not_success()
    {
        var r = BuildOutput.Evaluate(["x"], [new ProcessOutcome(1, "something odd happened", 1, false, null)]);
        Assert.Equal(StepStatus.Failed, r.Status);
        Assert.Contains("something odd happened", r.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void Timeout_and_unstartable_are_failures()
    {
        Assert.Equal(StepStatus.Failed, BuildOutput.Evaluate(["x"], [new ProcessOutcome(null, string.Empty, 9, true, null)]).Status);
        Assert.Equal(StepStatus.Failed, BuildOutput.Evaluate(["x"], [new ProcessOutcome(null, string.Empty, 0, false, "not found")]).Status);
        Assert.Equal(StepStatus.Failed, BuildOutput.Evaluate([], []).Status);
    }

    [Fact]
    public void Clean_build_passes() =>
        Assert.Equal(StepStatus.Passed, BuildOutput.Evaluate(["x"], [new ProcessOutcome(0, "Build succeeded.\n    0 Warning(s)\n    0 Error(s)", 1, false, null)]).Status);
}

public sealed class TestResultParsingTests
{
    private const string Xml = """
<assemblies><assembly name="X.dll" total="3" passed="1" failed="1" skipped="1" errors="0" time="0.5">
  <collection><test name="X.A.Works" result="Pass" /><test name="X.A.Breaks" result="Fail"><failure><message>Assert.Equal() Failure: 1 != 2</message></failure></test><test name="X.A.Later" result="Skip" /></collection>
</assembly></assemblies>
""";

    [Fact]
    public void Captures_counts_and_failure_details()
    {
        var r = TestRunner.Parse("X", Xml, exitCode: 1);
        Assert.Equal(StepStatus.Failed, r.Status);
        Assert.Equal((3, 1, 1, 1), (r.Total, r.Passed, r.Failed, r.Skipped));
        var f = Assert.Single(r.Failures);
        Assert.Equal("X.A.Breaks", f.Test);
        Assert.Contains("1 != 2", f.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Zero_tests_is_not_a_pass() =>
        Assert.Equal(StepStatus.NoTests, TestRunner.Parse("X", "<assemblies><assembly total=\"0\" passed=\"0\" failed=\"0\" skipped=\"0\" errors=\"0\" time=\"0\" /></assemblies>", 0).Status);

    [Fact]
    public void Nonzero_exit_without_failures_is_failure()
    {
        var r = TestRunner.Parse("X", "<assemblies><assembly total=\"2\" passed=\"2\" failed=\"0\" skipped=\"0\" errors=\"0\" time=\"0\" /></assemblies>", 3);
        Assert.Equal(StepStatus.Failed, r.Status);
        Assert.NotNull(r.Note);
    }

    [Fact]
    public void Combined_status_fails_if_any_suite_fails()
    {
        var ok = TestRunner.Parse("A", "<assemblies><assembly total=\"1\" passed=\"1\" failed=\"0\" skipped=\"0\" errors=\"0\" time=\"0\" /></assemblies>", 0);
        var bad = TestRunner.Parse("B", Xml, 1);
        Assert.Equal(StepStatus.Failed, TestResult.Combine(null, [ok, bad]).Status);
        Assert.Equal(StepStatus.Passed, TestResult.Combine(null, [ok]).Status);
        Assert.Equal(StepStatus.NoTests, TestResult.Combine(null, []).Status);
    }
}

public sealed class RuntimeHealthEvaluationTests
{
    private const string Exe = @"C:\luav\LUAV.Service.exe";
    private static readonly DateTimeOffset Now = new(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);

    private static ServiceSnapshot Snap(int pid = 42, string storage = "Healthy", int ageSeconds = 1, string app = "LUAV.Service", string path = Exe) =>
        new(app, "1.0", pid, path, Now.AddMinutes(-1), Now.AddSeconds(-ageSeconds), "Unavailable",
            [new("storage", storage, storage == "Healthy" ? null : "disk full"), new("sensor:etw.kernel-process", "Unavailable", "needs admin")]);

    private static IReadOnlyList<string> Eval(ServiceSnapshot? s, bool exited = false, IReadOnlyList<string>? errors = null) =>
        HealthEvaluator.Problems(s, 42, Exe, Now, TimeSpan.FromSeconds(5), exited, exited ? -1 : null, errors ?? []);

    [Fact]
    public void Healthy_required_components_from_launched_process_pass_even_if_sensors_unavailable() => Assert.Empty(Eval(Snap()));

    [Fact]
    public void Process_existence_without_health_report_fails() => Assert.Contains(Eval(null), p => p.Contains("No health snapshot", StringComparison.Ordinal));

    [Fact]
    public void Snapshot_from_another_process_fails_identity()
    {
        Assert.Contains(Eval(Snap(pid: 7)), p => p.Contains("Identity mismatch", StringComparison.Ordinal));
        Assert.Contains(Eval(Snap(app: "Other")), p => p.Contains("Identity mismatch", StringComparison.Ordinal));
        Assert.Contains(Eval(Snap(path: @"C:\elsewhere\LUAV.Service.exe")), p => p.Contains("Identity mismatch", StringComparison.Ordinal));
    }

    [Fact]
    public void Stale_snapshot_fails() => Assert.Contains(Eval(Snap(ageSeconds: 60)), p => p.Contains("stale", StringComparison.Ordinal));

    [Fact]
    public void Unhealthy_required_dependency_fails() => Assert.Contains(Eval(Snap(storage: "Faulted")), p => p.Contains("'storage' is Faulted", StringComparison.Ordinal));

    [Fact]
    public void Crash_and_logged_errors_fail()
    {
        Assert.Contains(Eval(Snap(), exited: true), p => p.Contains("exited unexpectedly", StringComparison.Ordinal));
        Assert.Contains(Eval(Snap(), errors: ["[12:00:00 ERR] boom"]), p => p.Contains("boom", StringComparison.Ordinal));
    }
}

public sealed class LastKnownGoodTests
{
    [Fact]
    public void Promote_copies_artifacts_and_points_to_them()
    {
        using var t = new TempDir();
        var bin = t.Write("bin/app.dll", "v1");
        var store = new LastKnownGoodStore(Path.Combine(t.Path, "lkg"));
        Assert.Null(store.Current());

        var e = store.Promote("abc123", "cycle-1", DateTimeOffset.UtcNow, new Dictionary<string, string> { ["App"] = Path.GetDirectoryName(bin)! });

        Assert.Equal("abc123", store.Current()!.Revision);
        Assert.Equal("v1", File.ReadAllText(Path.Combine(e.Directory, "App", "app.dll")));
        Assert.False(File.Exists(Path.Combine(t.Path, "lkg", "current.json.tmp")));
    }

    [Fact]
    public void Missing_artifact_promotes_nothing()
    {
        using var t = new TempDir();
        var store = new LastKnownGoodStore(Path.Combine(t.Path, "lkg"));
        Assert.Throws<DirectoryNotFoundException>(() =>
            store.Promote("r", "cycle-1", DateTimeOffset.UtcNow, new Dictionary<string, string> { ["App"] = Path.Combine(t.Path, "missing") }));
        Assert.Null(store.Current());
    }

    [Fact]
    public void Keeps_a_bounded_number_of_copies()
    {
        using var t = new TempDir();
        var bin = Path.GetDirectoryName(t.Write("bin/app.dll", "x"))!;
        var store = new LastKnownGoodStore(Path.Combine(t.Path, "lkg"), keep: 2);
        foreach (var i in Enumerable.Range(1, 4))
        {
            store.Promote("r" + i, $"cycle-{i}", DateTimeOffset.UtcNow, new Dictionary<string, string> { ["App"] = bin });
        }

        Assert.Equal(["cycle-3", "cycle-4"], Directory.GetDirectories(Path.Combine(t.Path, "lkg")).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.Equal("r4", store.Current()!.Revision);
    }
}

public sealed class VerdictTests
{
    private static readonly BuildResult Ok = BuildOutput.Evaluate(["x"], [new ProcessOutcome(0, string.Empty, 1, false, null)]);
    private static readonly BuildResult Broken = BuildOutput.Evaluate(["x"], [new ProcessOutcome(1, "a.cs(1,1): error CS1002: ; expected [b.csproj]", 1, false, null)]);
    private static readonly TestResult Passing = TestResult.Combine(null, [TestRunner.Parse("A", "<assemblies><assembly total=\"1\" passed=\"1\" failed=\"0\" skipped=\"0\" errors=\"0\" time=\"0\" /></assemblies>", 0)]);
    private static readonly RuntimeResult Healthy = new(StepStatus.Passed, "x", 1, 100, false, null, "1", "Unavailable", [], [], [], null, "forced");

    [Fact]
    public void Only_full_pass_is_verified()
    {
        Assert.Equal(Verdicts.Verified, Verdicts.Decide(Ok, Passing, Healthy, null));
        Assert.Equal(Verdicts.Failed, Verdicts.Decide(Broken, TestResult.NotRun(), RuntimeResult.NotRun("Build failed."), null));
        Assert.Equal(Verdicts.Partial, Verdicts.Decide(Ok, Passing, Healthy, "Security"));
        Assert.Equal(Verdicts.Partial, Verdicts.Decide(Ok, Passing, RuntimeResult.NotRun("skipped"), null));
        Assert.Equal(Verdicts.Partial, Verdicts.Decide(Ok, TestResult.Combine(null, []), Healthy, null));
        Assert.Equal(Verdicts.Failed, Verdicts.Decide(Ok, Passing, Healthy with { Status = StepStatus.Failed }, null));
    }
}

public sealed class RegressionDetectorTests
{
    private static IReadOnlyList<Metric> M(double startup) => [new("runtime.startup_ms", startup, "ms")];

    [Fact]
    public void Needs_minimum_history() => Assert.Empty(RegressionDetector.Detect(M(9000), [M(1000), M(1000)]));

    [Fact]
    public void Flags_value_beyond_ratio_and_floor()
    {
        var r = Assert.Single(RegressionDetector.Detect(M(2000), [M(1000), M(1100), M(900)]));
        Assert.Equal(1000, r.Baseline);
    }

    [Fact]
    public void Ignores_noise_within_tolerance()
    {
        Assert.Empty(RegressionDetector.Detect(M(1400), [M(1000), M(1000), M(1000)])); // below 1.5x
        Assert.Empty(RegressionDetector.Detect(M(400), [M(200), M(200), M(200)]));     // 2x but under +500 ms floor
    }
}

public sealed class FoundryReportTests
{
    [Fact]
    public void Report_escapes_recorded_text_and_shows_empty_state()
    {
        var empty = Report.Render([], null, 0, DateTimeOffset.UtcNow);
        Assert.Contains("No cycles recorded", empty, StringComparison.Ordinal);
        Assert.Contains("None yet", empty, StringComparison.Ordinal);

        var build = BuildOutput.Evaluate(["x"], [new ProcessOutcome(1, "a.cs(1,1): error CS1: <script>alert(1)</script> [b.csproj]", 1, false, null)]);
        var rec = new CycleRecord("cycle-1", DateTimeOffset.UtcNow, 1, "abc", "Release", new EnvironmentInfo("os", "rt", "X64", 4, false),
            new ChangeSummary(false, false, 0, 1, 0, ["src/b/a.cs"], false, ["b"]), build, TestResult.NotRun(), RuntimeResult.NotRun("Build failed."),
            [], [], Cycle.Capabilities(RuntimeResult.NotRun("Build failed.")), Verdicts.Failed, Cycle.FailedChecks(build, TestResult.NotRun(), RuntimeResult.NotRun("x")), null);
        var html = Report.Render([rec], null, 0, DateTimeOffset.UtcNow);
        Assert.DoesNotContain("<script>alert", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
    }
}

/// <summary>
/// End-to-end cycles against a throwaway repository with a real <c>dotnet build</c>: detects a change,
/// builds, captures a real compiler failure, reports it, and leaves the last known-good build untouched.
/// </summary>
[Trait("Category", "Integration")]
public sealed class FoundryCycleIntegrationTests
{
    private const string Project = "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework><Nullable>enable</Nullable></PropertyGroup></Project>";

    [Fact]
    public async Task Real_build_failure_is_captured_reported_and_does_not_replace_last_known_good()
    {
        using var t = new TempDir();
        t.Write("LUAV.slnx", "<Solution><Project Path=\"src/Lib/Lib.csproj\" /></Solution>");
        t.Write("src/Lib/Lib.csproj", Project);
        t.Write("src/Lib/Good.cs", "namespace Lib; public static class Good { public static int One() => 1; }");

        // Seed a last known-good pointer as an earlier verified cycle would have.
        var lkgBin = Path.GetDirectoryName(t.Write("seed/app.dll", "verified"))!;
        var cycle = new Cycle(t.Path);
        var seeded = cycle.Lkg.Promote("seed-rev", "cycle-seed", DateTimeOffset.UtcNow, new Dictionary<string, string> { ["App"] = lkgBin });
        var options = new CycleOptions("Release", null, Force: false, All: false, SkipRuntime: true, TimeSpan.FromSeconds(5));
        var ct = TestContext.Current.CancellationToken;

        // 1. First cycle: initial snapshot, real build passes (no tests, no runtime => not verified, not promoted).
        var first = await cycle.RunAsync(options, ct);
        Assert.NotNull(first);
        Assert.True(first.Changes.Initial);
        Assert.Equal(StepStatus.Passed, first.Build.Status);
        Assert.Equal(Verdicts.Partial, first.Verdict);
        Assert.Null(first.PromotedToLastKnownGood);

        // 2. No change: no cycle.
        Assert.Null(await cycle.RunAsync(options, ct));

        // 2b. Forced with no change: everything is rebuilt, not nothing.
        var forced = await cycle.RunAsync(options with { Force = true }, ct);
        Assert.NotNull(forced);
        Assert.True(forced.Changes.AllProjects);
        Assert.Equal(StepStatus.Passed, forced.Build.Status);

        // 3. Introduce a compile error: change detected, build fails with the real compiler error, reported.
        t.Write("src/Lib/Bad.cs", "namespace Lib; public static class Bad { public static int Two() => undefinedSymbol; }");
        var failed = await cycle.RunAsync(options, ct);
        Assert.NotNull(failed);
        Assert.Equal(["src/Lib/Bad.cs"], failed.Changes.Paths);
        Assert.Equal(["Lib"], failed.Changes.AffectedProjects);
        Assert.Equal(StepStatus.Failed, failed.Build.Status);
        var error = Assert.Single(failed.Build.Diagnostics, d => d.Severity == "error");
        Assert.Equal("CS0103", error.Code);
        Assert.Equal("Lib", error.Project);
        Assert.Equal(StepStatus.NotRun, failed.Tests.Status);
        Assert.Equal(Verdicts.Failed, failed.Verdict);
        Assert.Contains(failed.FailedChecks, f => f.Contains("CS0103", StringComparison.Ordinal));
        Assert.True(File.Exists(Path.Combine(t.Path, ".foundry", "history", failed.Id + ".json")));

        // 4. Last known-good is untouched.
        var current = cycle.Lkg.Current();
        Assert.Equal(seeded, current);
        Assert.Equal("verified", File.ReadAllText(Path.Combine(current!.Directory, "App", "app.dll")));

        // 5. The failing change stays affected until it builds, even if an unrelated file changes next.
        t.Write("src/Lib/Good.cs", "namespace Lib; public static class Good { public static int One() => 1 + 0; }");
        var (changes, _, _, _) = cycle.DetectChanges(all: false);
        Assert.Contains("src/Lib/Bad.cs", changes.Added);
    }
}