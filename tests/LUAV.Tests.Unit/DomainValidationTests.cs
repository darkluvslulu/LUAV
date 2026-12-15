using LUAV.Domain.Detection;
using LUAV.Domain.Files;
using LUAV.Domain.Health;
using LUAV.Domain.Results;
using LUAV.Domain.Scanning;

namespace LUAV.Tests.Unit;

public sealed class ResultTests
{
    [Fact]
    public void Success_has_value_and_no_error()
    {
        Result<int> r = 5;
        Assert.True(r.IsSuccess);
        Assert.Equal(5, r.Value);
        Assert.Null(r.Error);
    }

    [Fact]
    public void Failure_value_access_throws()
    {
        Result<int> r = new Error("x", "y");
        Assert.False(r.IsSuccess);
        Assert.Throws<InvalidOperationException>(() => r.Value);
    }

    [Fact]
    public void Failure_requires_error() =>
        Assert.Throws<ArgumentNullException>(() => Result.Failure(null!));

    [Fact]
    public void Non_generic_success_and_failure()
    {
        Assert.True(Result.Success().IsSuccess);
        Assert.False(Result.Failure(new Error("a", "b")).IsSuccess);
    }
}

public sealed class DomainValidationTests
{
    private static readonly string Hash = new('a', 64);

    [Fact]
    public void FileIdentity_accepts_valid() => Assert.True(FileIdentity.Create(@"C:\x.exe", 10, Hash).IsSuccess);

    [Theory]
    [InlineData("", 1, "file.path.empty")]
    [InlineData(@"C:\x", -1, "file.size.negative")]
    public void FileIdentity_rejects_invalid(string path, long size, string code) =>
        Assert.Equal(code, FileIdentity.Create(path, size, Hash).Error?.Code);

    [Theory]
    [InlineData("abc")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg")]
    public void FileIdentity_rejects_bad_hash(string hash) =>
        Assert.Equal("file.sha256.invalid", FileIdentity.Create(@"C:\x", 1, hash).Error?.Code);

    [Theory]
    [InlineData(-0.01)]
    [InlineData(1.01)]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    public void Confidence_rejects_out_of_range(double v) => Assert.False(Confidence.Create(v).IsSuccess);

    [Theory]
    [InlineData(0.0, ConfidenceBand.Low)]
    [InlineData(0.6, ConfidenceBand.Medium)]
    [InlineData(0.9, ConfidenceBand.High)]
    [InlineData(1.0, ConfidenceBand.High)]
    public void Confidence_bands(double v, ConfidenceBand band) => Assert.Equal(band, Confidence.Create(v).Value.Band);

    [Fact]
    public void Evidence_rejects_empty_unknown_kind_and_long_note()
    {
        Assert.False(EvidenceReference.Create(EvidenceKind.FileContent, " ").IsSuccess);
        Assert.False(EvidenceReference.Create((EvidenceKind)42, "x").IsSuccess);
        Assert.False(EvidenceReference.Create(EvidenceKind.FileContent, "x", new string('n', 513)).IsSuccess);
    }

    [Fact]
    public void Detection_requires_evidence_explanation_version_and_known_severity()
    {
        var c = Confidence.Create(0.5).Value;
        var ev = EvidenceReference.Create(EvidenceKind.FileContent, Hash).Value;

        Assert.Equal("detection.evidence.empty", DetectionResult.Create("r", 1, Severity.Low, c, "why", []).Error?.Code);
        Assert.Equal("detection.explanation.empty", DetectionResult.Create("r", 1, Severity.Low, c, " ", [ev]).Error?.Code);
        Assert.Equal("detection.rule_version.invalid", DetectionResult.Create("r", 0, Severity.Low, c, "why", [ev]).Error?.Code);
        Assert.Equal("detection.severity.invalid", DetectionResult.Create("r", 1, (Severity)9, c, "why", [ev]).Error?.Code);
        Assert.True(DetectionResult.Create("r", 1, Severity.Low, c, "why", [ev]).IsSuccess);
    }

    [Fact]
    public void Detection_copies_evidence_list()
    {
        var ev = new List<EvidenceReference> { EvidenceReference.Create(EvidenceKind.FileContent, Hash).Value };
        var d = DetectionResult.Create("r", 1, Severity.Low, Confidence.Create(1).Value, "why", ev).Value;
        ev.Clear();
        Assert.Single(d.Evidence);
    }

    [Theory]
    [InlineData("relative\\path", "scan.path.not_rooted")]
    [InlineData("", "scan.path.invalid")]
    [InlineData(@"\\.\PhysicalDrive0", "scan.path.device")]
    public void ScanRequest_rejects_invalid_paths(string path, string code) =>
        Assert.Equal(code, ScanRequest.Create(path).Error?.Code);

    [Fact]
    public void ScanRequest_normalises_path_and_assigns_id()
    {
        var r = ScanRequest.Create(@"C:\Users\..\Windows").Value;
        Assert.Equal(@"C:\Windows", r.Path);
        Assert.NotEqual(Guid.Empty, r.Id);
    }

    [Fact]
    public void ScanRequest_rejects_size_out_of_range() =>
        Assert.Equal("scan.max_size.range", ScanRequest.Create(@"C:\x", maxFileSize: 0).Error?.Code);

    [Theory]
    [InlineData(new[] { HealthStatus.Healthy, HealthStatus.Healthy }, HealthStatus.Healthy)]
    [InlineData(new[] { HealthStatus.Healthy, HealthStatus.Degraded }, HealthStatus.Degraded)]
    [InlineData(new[] { HealthStatus.Healthy, HealthStatus.Unknown }, HealthStatus.Unknown)]
    [InlineData(new[] { HealthStatus.Degraded, HealthStatus.Unavailable }, HealthStatus.Unavailable)]
    [InlineData(new[] { HealthStatus.Unavailable, HealthStatus.Faulted }, HealthStatus.Faulted)]
    [InlineData(new HealthStatus[0], HealthStatus.Unknown)]
    public void HealthReport_overall_is_worst(HealthStatus[] statuses, HealthStatus expected)
    {
        var now = DateTimeOffset.UnixEpoch;
        var report = HealthReport.From([.. statuses.Select((s, i) => new ComponentHealth($"c{i}", s, null, now))], now);
        Assert.Equal(expected, report.Overall);
    }
}