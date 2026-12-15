using System.Text;

using LUAV.Detection.Rules;
using LUAV.Detection.Scanning;
using LUAV.Domain.Detection;
using LUAV.Domain.Files;
using LUAV.Domain.Scanning;

namespace LUAV.Tests.Unit;

public sealed class EicarRuleTests
{
    // Built at runtime and only held in memory: writing it to disk would (correctly) trigger Defender.
    private static readonly byte[] Eicar = Encoding.ASCII.GetBytes(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    private static readonly FileIdentity Subject = FileIdentity.Create(@"C:\t\eicar.com", 68, new string('0', 64)).Value;
    private readonly EicarRule _rule = new();

    [Fact]
    public void Detects_exact_test_string()
    {
        var d = _rule.Evaluate(Subject, Eicar);
        Assert.NotNull(d);
        Assert.Equal("static.eicar-test-file", d.RuleId);
        Assert.Equal(EvidenceKind.FileContent, Assert.Single(d.Evidence).Kind);
        Assert.Equal(Subject.Sha256, d.Evidence[0].Id);
    }

    [Fact]
    public void Allows_trailing_whitespace() => Assert.NotNull(_rule.Evaluate(Subject, [.. Eicar, (byte)'\r', (byte)'\n', (byte)' ']));

    [Fact]
    public void Rejects_trailing_content() => Assert.Null(_rule.Evaluate(Subject, [.. Eicar, (byte)'x']));

    [Fact]
    public void Rejects_prefix_content() => Assert.Null(_rule.Evaluate(Subject, [(byte)' ', .. Eicar]));

    [Fact]
    public void Rejects_over_128_bytes() => Assert.Null(_rule.Evaluate(Subject, [.. Eicar, .. Enumerable.Repeat((byte)' ', 61)]));
}

public sealed class FileScannerTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("luav-scan-").FullName;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Benign marker rule so scanner tests never write real test signatures to disk.</summary>
    private sealed class MarkerRule : IContentRule
    {
        public string RuleId => "test.marker";

        public int Version => 1;

        public DetectionResult? Evaluate(FileIdentity file, ReadOnlySpan<byte> content) =>
            content.IndexOf("LUAV-MARKER"u8) >= 0
                ? DetectionResult.Create(RuleId, 1, Severity.Low, Confidence.Create(1).Value, "marker", [EvidenceReference.Create(EvidenceKind.FileContent, file.Sha256).Value]).Value
                : null;
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static FileScanner Scanner() => new([new MarkerRule()], TimeProvider.System);

    [Fact]
    public async Task Scans_directory_and_reports_counts()
    {
        await File.WriteAllTextAsync(Path.Combine(_dir, "a.txt"), "clean", Ct);
        await File.WriteAllTextAsync(Path.Combine(_dir, "b.txt"), "has LUAV-MARKER inside", Ct);
        Directory.CreateDirectory(Path.Combine(_dir, "sub"));
        await File.WriteAllTextAsync(Path.Combine(_dir, "sub", "c.txt"), "LUAV-MARKER", Ct);

        var result = await Scanner().ScanAsync(ScanRequest.Create(_dir).Value, Ct);

        Assert.Equal(ScanOutcome.Completed, result.Outcome);
        Assert.Equal(3, result.FilesScanned);
        Assert.Equal(2, result.Detections.Count);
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
    public async Task Hash_is_sha256_of_full_content_beyond_rule_prefix()
    {
        var path = Path.Combine(_dir, "m.txt");
        var content = "LUAV-MARKER" + new string('z', FileScanner.MaxRuleBytes);
        await File.WriteAllTextAsync(path, content, Ct);
        var expected = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(content)));

        var result = await Scanner().ScanAsync(ScanRequest.Create(path).Value, Ct);
        Assert.Equal(expected, Assert.Single(result.Detections).Evidence[0].Id);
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