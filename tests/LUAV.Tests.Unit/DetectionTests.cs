using System.Text;

using LUAV.Detection.Inspection;
using LUAV.Detection.Rules;
using LUAV.Detection.Scanning;
using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;
using LUAV.Domain.Scanning;

namespace LUAV.Tests.Unit;

[Trait("Category", "Security")]
public sealed class EicarRuleTests
{
    private static readonly byte[] Eicar = Encoding.ASCII.GetBytes(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    private readonly EicarContentRule _rule = new();

    private static RuleContext Ctx(byte[] content) => new(new string('0', 64), content.Length, FileFormat.Text, content, null, [], []);

    private RuleOutcome? Eval(byte[] content) => _rule.AppliesTo(Ctx(content)) ? _rule.Evaluate(Ctx(content)).SingleOrDefault() : null;

    [Fact]
    public void Detects_exact_test_string()
    {
        var d = Eval(Eicar);
        Assert.NotNull(d);
        Assert.True(d.Definitive);
        Assert.Equal("content.eicar-test-file", d.Detection.RuleId);
        Assert.Equal(Severity.Informational, d.Detection.Severity);
        Assert.Equal("test-file", d.Detection.Category);
    }

    [Fact]
    public void Allows_trailing_whitespace() => Assert.NotNull(Eval([.. Eicar, (byte)'\r', (byte)'\n', (byte)' ']));

    [Fact]
    public void Rejects_trailing_content() => Assert.Null(Eval([.. Eicar, (byte)'x']));

    [Fact]
    public void Rejects_prefix_content() => Assert.Null(Eval([(byte)' ', .. Eicar]));

    [Fact]
    public void Rejects_over_128_bytes() => Assert.Null(Eval([.. Eicar, .. Enumerable.Repeat((byte)' ', 61)]));
}

[Trait("Category", "Unit")]
public sealed class FileScannerTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("luav-scan-").FullName;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    /// <summary>Benign marker rule so scanner tests never write real test signatures to disk.</summary>
    private static FileScanner Scanner()
    {
        var hashes = new HashIntelligence();
        var inspector = new FileInspector(new FileInspectorOptions(), hashes, [.. BuiltInRules.Create(hashes), new ProbeRule()]);
        return new FileScanner(new InspectionService(inspector), TimeProvider.System);
    }

    [Fact]
    public async Task Scans_directory_and_reports_counts()
    {
        await File.WriteAllTextAsync(Path.Combine(_dir, "a.txt"), "clean", Ct);
        await File.WriteAllTextAsync(Path.Combine(_dir, "b.txt"), "has LUAV-MARKER inside", Ct);
        Directory.CreateDirectory(Path.Combine(_dir, "sub"));
        await File.WriteAllTextAsync(Path.Combine(_dir, "sub", "c.txt"), "LUAV-MARKER", Ct);

        var result = await Scanner().ScanAsync(ScanRequest.Create(_dir).Value, Ct);

        // Text has no structural analysis and YARA-X is not configured here, so files are Unsupported or
        // Suspicious (marker): the scan is honestly not "Completed" (clean-equivalent).
        Assert.Equal(ScanOutcome.CompletedWithErrors, result.Outcome);
        Assert.Equal(3, result.FilesScanned);
        Assert.Equal(2, result.Detections.Count);
        Assert.Equal(3, result.Inspections.Count);
        Assert.Equal(2, result.Inspections.Count(i => i.Verdict == InspectionVerdict.Suspicious));
    }

    [Fact]
    public async Task Fully_analysed_clean_files_complete_cleanly()
    {
        await File.WriteAllBytesAsync(Path.Combine(_dir, "a.exe"), Fixtures.PeBuilder.Plain().Build(), Ct);
        var result = await Scanner().ScanAsync(ScanRequest.Create(_dir).Value, Ct);
        Assert.Equal(ScanOutcome.Completed, result.Outcome);
        Assert.Equal(InspectionVerdict.Clean, Assert.Single(result.Inspections).Verdict);
    }

    [Fact]
    public async Task Non_recursive_ignores_subdirectories()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "sub"));
        await File.WriteAllTextAsync(Path.Combine(_dir, "sub", "c.txt"), "LUAV-MARKER", Ct);
        var result = await Scanner().ScanAsync(ScanRequest.Create(_dir, recursive: false).Value, Ct);
        Assert.Equal(0, result.FilesScanned);
    }

    [Fact]
    public async Task Oversize_files_are_skipped_and_outcome_is_not_clean()
    {
        await File.WriteAllTextAsync(Path.Combine(_dir, "big.txt"), new string('x', 100), Ct);
        var result = await Scanner().ScanAsync(ScanRequest.Create(_dir, maxFileSize: 10).Value, Ct);
        Assert.Equal(1, result.FilesSkipped);
        Assert.Equal(ScanOutcome.CompletedWithErrors, result.Outcome);
    }

    [Fact]
    public async Task Missing_path_fails()
    {
        var result = await Scanner().ScanAsync(ScanRequest.Create(Path.Combine(_dir, "nope")).Value, Ct);
        Assert.Equal(ScanOutcome.Failed, result.Outcome);
        Assert.Equal("scan.path.not_found", Assert.Single(result.Errors).Code);
    }

    [Fact]
    public async Task Cancellation_returns_partial_result()
    {
        await File.WriteAllTextAsync(Path.Combine(_dir, "a.txt"), "x", Ct);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var result = await Scanner().ScanAsync(ScanRequest.Create(_dir).Value, cts.Token);
        Assert.Equal(ScanOutcome.Cancelled, result.Outcome);
    }
}

[Trait("Category", "Unit")]
public sealed class VerdictPolicyTests
{
    private static StageResult S(InspectionStage s, StageStatus st = StageStatus.Completed) => new(s, st, 0, "d");

    private static readonly StageResult[] Ok = [S(InspectionStage.Validation), S(InspectionStage.Identity), S(InspectionStage.Hashing), S(InspectionStage.PeAnalysis), S(InspectionStage.Rules)];

    private static RuleOutcome Outcome(bool definitive, double confidence = 0.9) => new(
        DetectionResult.Create("r", 1, Severity.High, Confidence.Create(confidence).Value, "x", [EvidenceReference.Create(EvidenceKind.InspectionFinding, "f").Value]).Value, definitive);

    private static Finding F(string group, bool weak = false) => new(group + ".id", group, FindingKind.Observation, "pe", "d", weak);

    [Fact]
    public void Clean_only_when_everything_completed_and_nothing_found() =>
        Assert.Equal(InspectionVerdict.Clean, VerdictPolicy.Decide(Ok, [], [F("w", weak: true)], FileFormat.PortableExecutable, false).Verdict);

    [Fact]
    public void Failed_when_hashing_failed() =>
        Assert.Equal(InspectionVerdict.Failed, VerdictPolicy.Decide([.. Ok[..2], S(InspectionStage.Hashing, StageStatus.Failed)], [Outcome(true)], [], FileFormat.Unknown, false).Verdict);

    [Fact]
    public void Change_during_inspection_beats_a_detection() =>
        Assert.Equal(InspectionVerdict.Incomplete, VerdictPolicy.Decide(Ok, [Outcome(true)], [], FileFormat.PortableExecutable, true).Verdict);

    [Fact]
    public void Definitive_match_is_malicious_even_with_a_failed_stage()
    {
        var d = VerdictPolicy.Decide([.. Ok, S(InspectionStage.YaraScan, StageStatus.Failed)], [Outcome(true, 0.95)], [], FileFormat.PortableExecutable, false);
        Assert.Equal(InspectionVerdict.Malicious, d.Verdict);
        Assert.Equal(0.95, d.Confidence?.Value);
        Assert.Contains("YaraScan", d.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Failed_or_limited_stage_without_definitive_match_is_incomplete()
    {
        Assert.Equal(InspectionVerdict.Incomplete, VerdictPolicy.Decide([.. Ok, S(InspectionStage.ArchiveInspection, StageStatus.LimitReached)], [Outcome(false)], [], FileFormat.Zip, false).Verdict);
        Assert.Equal(InspectionVerdict.Incomplete, VerdictPolicy.Decide([.. Ok, S(InspectionStage.SignatureVerification, StageStatus.Failed)], [], [], FileFormat.PortableExecutable, false).Verdict);
    }

    [Fact]
    public void Persistence_failure_does_not_change_the_verdict() =>
        Assert.Equal(InspectionVerdict.Clean, VerdictPolicy.Decide([.. Ok, S(InspectionStage.Persistence, StageStatus.Failed)], [], [], FileFormat.PortableExecutable, false).Verdict);

    [Fact]
    public void Non_definitive_detection_is_suspicious() =>
        Assert.Equal(InspectionVerdict.Suspicious, VerdictPolicy.Decide(Ok, [Outcome(false, 0.5)], [], FileFormat.PortableExecutable, false).Verdict);

    [Fact]
    public void One_strong_indicator_is_unknown_and_weak_ones_do_not_count()
    {
        Assert.Equal(InspectionVerdict.Unknown, VerdictPolicy.Decide(Ok, [], [F("pe.structure"), F("pe.structure"), F("pe.overlay", weak: true)], FileFormat.PortableExecutable, false).Verdict);
    }

    [Fact]
    public void Format_without_analysis_and_without_yara_is_unsupported()
    {
        Assert.Equal(InspectionVerdict.Unsupported, VerdictPolicy.Decide(Ok, [], [], FileFormat.Pdf, false).Verdict);
        Assert.Equal(InspectionVerdict.Clean, VerdictPolicy.Decide([.. Ok, S(InspectionStage.YaraScan)], [], [], FileFormat.Pdf, false).Verdict);
    }

    [Fact]
    public void Independent_indicator_confidence_is_capped_and_documented()
    {
        var rule = new IndependentIndicatorsRule();
        static RuleContext Ctx(params Finding[] f) => new(new string('0', 64), 1, FileFormat.PortableExecutable, Array.Empty<byte>(), null, f, []);
        Assert.Empty(rule.Evaluate(Ctx(F("a"), F("a"), F("b", weak: true))));
        Assert.Equal(0.40, rule.Evaluate(Ctx(F("a"), F("b"))).Single().Detection.Confidence.Value, 3);
        Assert.Equal(0.60, rule.Evaluate(Ctx(F("a"), F("b"), F("c"), F("d"))).Single().Detection.Confidence.Value, 3);
        Assert.Equal(0.70, rule.Evaluate(Ctx(F("a"), F("b"), F("c"), F("d"), F("e"), F("f"), F("g"))).Single().Detection.Confidence.Value, 3);
    }

    [Fact]
    public void Yara_metadata_drives_detection()
    {
        var rule = new YaraMatchRule();
        var m = new YaraMatch("default", "luav_fixture", new Dictionary<string, string> { ["verdict"] = "malicious", ["severity"] = "critical", ["confidence"] = "0.97", ["category"] = "fixture", ["description"] = "Fixture." });
        var o = rule.Evaluate(new(new string('0', 64), 1, FileFormat.Text, Array.Empty<byte>(), null, [], [m])).Single();
        Assert.True(o.Definitive);
        Assert.Equal(Severity.Critical, o.Detection.Severity);
        Assert.Equal(0.97, o.Detection.Confidence.Value);
        Assert.Equal("yara:default.luav_fixture", o.Detection.RuleId);
        Assert.Equal("fixture", o.Detection.Category);

        var plain = rule.Evaluate(new(new string('0', 64), 1, FileFormat.Text, Array.Empty<byte>(), null, [], [new YaraMatch("default", "x", new Dictionary<string, string>())])).Single();
        Assert.False(plain.Definitive);
        Assert.Equal(0.5, plain.Detection.Confidence.Value);
    }

    [Fact]
    public void Hash_list_rejects_malformed_lines_and_reports_them()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllLines(path, ["# comment", "not-a-hash\tx\ty", new string('a', 64) + "\tmalware\tThing"]);
            var h = new HashIntelligence();
            var problems = h.LoadFile(path);
            Assert.Single(problems);
            Assert.NotNull(h.Find(new string('a', 64)));
            Assert.StartsWith("hashes-2-", h.Version, StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(path);
        }
    }
}