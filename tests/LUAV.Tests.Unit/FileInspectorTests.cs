using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

using LUAV.Detection.Inspection;
using LUAV.Detection.Rules;
using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;
using LUAV.Storage.Sqlite;
using LUAV.Tests.Unit.Fixtures;

using Microsoft.Data.Sqlite;

namespace LUAV.Tests.Unit;

/// <summary>A rule that runs a test action during inspection (deterministic injection of races) and matches a marker.</summary>
internal sealed class ProbeRule(Action? during = null) : IStaticRule
{
    public RuleDescriptor Descriptor { get; } = new("test.probe", "Test probe", 1, "Test marker rule.", "test", Severity.Low, "Marker text in the prefix.");

    public bool AppliesTo(RuleContext context) => true;

    public IEnumerable<RuleOutcome> Evaluate(RuleContext context)
    {
        during?.Invoke();
        if (context.Prefix.Span.IndexOf("LUAV-MARKER"u8) >= 0)
        {
            yield return new RuleOutcome(
                DetectionResult.Create("test.marker", 1, Severity.Low, Confidence.Create(0.5).Value, "marker",
                    [EvidenceReference.Create(EvidenceKind.InspectionFinding, "marker").Value], "test").Value,
                Definitive: false);
        }
    }
}

/// <summary>A rule that always throws (stage failure must be visible).</summary>
internal sealed class ThrowingRule : IStaticRule
{
    public RuleDescriptor Descriptor { get; } = new("test.throws", "Throws", 1, "Always throws.", "test", Severity.Low, "None.");

    public bool AppliesTo(RuleContext context) => true;

    public IEnumerable<RuleOutcome> Evaluate(RuleContext context) => throw new InvalidOperationException("boom");
}

[Trait("Category", "Unit")]
public sealed class FileInspectorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("luav-inspect-").FullName;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static FileInspector Inspector(FileInspectorOptions? options = null, params IStaticRule[] extra)
    {
        var hashes = new HashIntelligence();
        return new FileInspector(options ?? new FileInspectorOptions(), hashes, [.. BuiltInRules.Create(hashes), .. extra]);
    }

    private string Write(string name, byte[] content)
    {
        var p = Path.Combine(_dir, name);
        File.WriteAllBytes(p, content);
        return p;
    }

    private static StageResult Stage(InspectionResult r, InspectionStage s) => Assert.Single(r.Stages, x => x.Stage == s);

    [Fact]
    public async Task Hashes_are_correct_for_a_multi_buffer_file()
    {
        var content = PeBuilder.Random((3 * 1024 * 1024) + 17);
        var r = await Inspector().InspectFileAsync(Write("big.bin", content), Ct);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(content)), r.File!.Sha256);
        Assert.Equal(Convert.ToHexStringLower(SHA512.HashData(content)), r.File.Sha512);
        Assert.Equal(content.Length, r.File.Size);
        Assert.Equal(StageStatus.Completed, Stage(r, InspectionStage.Hashing).Status);
    }

    [Fact]
    public async Task Clean_pe_is_clean_with_unavailable_stages_named()
    {
        var r = await Inspector().InspectFileAsync(Write("plain.exe", PeBuilder.Plain().Build()), Ct);
        Assert.Equal(InspectionVerdict.Clean, r.Verdict);
        Assert.Equal(FileFormat.PortableExecutable, r.Format);
        Assert.NotNull(r.Pe);
        Assert.Equal(StageStatus.Unavailable, Stage(r, InspectionStage.SignatureVerification).Status);
        Assert.Equal(StageStatus.Unavailable, Stage(r, InspectionStage.YaraScan).Status);
        Assert.Contains("Not available", r.Reason, StringComparison.Ordinal);
        Assert.Null(r.Confidence);
    }

    [Fact]
    public async Task Pe_with_independent_indicators_is_suspicious_with_traceable_evidence()
    {
        var image = new PeBuilder { EntryPointOverride = 0x0090_0000 }
            .Section(".text", PeBuilder.Code | PeBuilder.Execute | PeBuilder.Read | PeBuilder.Write, PeBuilder.Random(0x2000))
            .Imports("KERNEL32.dll", "LoadLibraryA", "GetProcAddress").Build();
        var r = await Inspector().InspectFileAsync(Write("odd.exe", image), Ct);
        Assert.Equal(InspectionVerdict.Suspicious, r.Verdict);
        var d = Assert.Single(r.Detections, x => x.RuleId == "heuristic.independent-indicators");
        Assert.All(d.Evidence, e => Assert.Contains(r.Findings, f => f.Id == e.Id));
        Assert.InRange(d.Confidence.Value, 0.4, 0.7);
        Assert.Equal(d.Confidence, r.Confidence);
    }

    [Fact]
    public async Task Duplicate_representations_of_one_indicator_count_once()
    {
        // High-entropy code + resolver-only imports + empty executable section are all "packing": one group, not three.
        var image = new PeBuilder()
            .Section(".text", PeBuilder.Code | PeBuilder.Execute | PeBuilder.Read, PeBuilder.Random(0x2000))
            .Section(".stub", PeBuilder.Code | PeBuilder.Execute | PeBuilder.Read, [], virtualSize: 0x20000)
            .Imports("KERNEL32.dll", "LoadLibraryA", "GetProcAddress").Build();
        var r = await Inspector().InspectFileAsync(Write("packed.exe", image), Ct);
        Assert.True(r.Findings.Count(f => f.Group == "pe.packing") >= 2);
        Assert.Equal(InspectionVerdict.Unknown, r.Verdict);
        Assert.DoesNotContain(r.Detections, d => d.RuleId == "heuristic.independent-indicators");
    }

    [Fact]
    public async Task Malformed_pe_is_inspected_safely()
    {
        var image = PeBuilder.Plain().Build();
        image[0x40] = 0;
        var r = await Inspector().InspectFileAsync(Write("broken.exe", image), Ct);
        Assert.Equal(StageStatus.Completed, Stage(r, InspectionStage.PeAnalysis).Status);
        Assert.Contains(r.Findings, f => f.Id == "pe.malformed");
        Assert.Equal(InspectionVerdict.Unknown, r.Verdict);
    }

    [Fact]
    public void Eicar_in_memory_is_detected_by_hash_and_content_without_touching_disk()
    {
        var eicar = Encoding.ASCII.GetBytes(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        var r = Inspector().InspectBytes("eicar.com", eicar, Ct);
        Assert.Equal(InspectionVerdict.Malicious, r.Verdict);
        Assert.Equal(HashIntelligence.EicarSha256, r.File!.Sha256);
        Assert.Contains(r.Detections, d => d.RuleId == "hash.known-indicator" && d.Category == "test-file");
        Assert.Contains(r.Detections, d => d.RuleId == "content.eicar-test-file");
        Assert.Contains("harmless test file", r.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unsupported_format_is_reported_honestly()
    {
        var r = await Inspector().InspectFileAsync(Write("doc.pdf", Encoding.ASCII.GetBytes("%PDF-1.7\n...")), Ct);
        Assert.Equal(FileFormat.Pdf, r.Format);
        Assert.Equal(InspectionVerdict.Unsupported, r.Verdict);
        Assert.Contains("no structural analysis", r.Reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("missing.exe", "does not exist")]
    [InlineData("relative\\x.exe", "fully qualified")]
    public async Task Invalid_or_missing_paths_fail(string name, string reason)
    {
        var path = name.Contains('\\', StringComparison.Ordinal) ? name : Path.Combine(_dir, name);
        var r = await Inspector().InspectFileAsync(path, Ct);
        Assert.Equal(InspectionVerdict.Failed, r.Verdict);
        Assert.Null(r.File);
        Assert.Contains(reason, r.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Directory_is_not_a_file()
    {
        var r = await Inspector().InspectFileAsync(_dir, Ct);
        Assert.Equal(InspectionVerdict.Failed, r.Verdict);
        Assert.Contains("directory", r.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Locked_file_fails_and_is_never_clean()
    {
        var path = Write("locked.bin", [1, 2, 3]);
        using var lockHandle = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var r = await Inspector().InspectFileAsync(path, Ct);
        Assert.Equal(InspectionVerdict.Failed, r.Verdict);
        Assert.Contains("locked", r.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Writers_are_denied_during_inspection_when_possible()
    {
        var path = Write("stable.txt", Encoding.ASCII.GetBytes("hello"));
        Exception? attempt = null;
        var r = await Inspector(null, new ProbeRule(() =>
        {
            try
            {
                using var w = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
            }
            catch (IOException ex)
            {
                attempt = ex;
            }
        })).InspectFileAsync(path, Ct);
        Assert.IsType<IOException>(attempt, exactMatch: false);
        Assert.Equal(StageStatus.Completed, Stage(r, InspectionStage.StabilityCheck).Status);
    }

    [Fact]
    public async Task Modification_during_inspection_invalidates_the_result()
    {
        var path = Write("changing.txt", Encoding.ASCII.GetBytes("LUAV-MARKER original content"));
        using var writer = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
        var r = await Inspector(null, new ProbeRule(() =>
        {
            writer.Position = 0;
            writer.Write("XXXX"u8);
            writer.Flush();
        })).InspectFileAsync(path, Ct);
        Assert.Equal(InspectionVerdict.Incomplete, r.Verdict);
        Assert.Equal(StageStatus.Failed, Stage(r, InspectionStage.StabilityCheck).Status);
        Assert.Empty(r.Detections);
        Assert.Contains("changed during inspection", r.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Deletion_during_inspection_is_detected()
    {
        var path = Write("vanishing.txt", Encoding.ASCII.GetBytes("text"));
        using var other = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
        var r = await Inspector(null, new ProbeRule(() => File.Delete(path))).InspectFileAsync(path, Ct);
        Assert.Equal(InspectionVerdict.Incomplete, r.Verdict);
        Assert.Contains("deleted", Stage(r, InspectionStage.StabilityCheck).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_failing_rule_makes_the_result_incomplete_not_clean()
    {
        var r = await Inspector(null, new ThrowingRule()).InspectFileAsync(Write("a.txt", [65]), Ct);
        Assert.Equal(InspectionVerdict.Incomplete, r.Verdict);
        Assert.Contains("test.throws", Stage(r, InspectionStage.Rules).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Oversized_file_is_incomplete_with_no_fabricated_hash()
    {
        var r = await Inspector(new FileInspectorOptions { MaxFileSize = 10 }).InspectFileAsync(Write("big.txt", new byte[100]), Ct);
        Assert.Equal(InspectionVerdict.Incomplete, r.Verdict);
        Assert.Null(r.File);
        Assert.Equal(StageStatus.LimitReached, Stage(r, InspectionStage.Hashing).Status);
    }

    [Fact]
    public async Task Cancellation_stops_a_large_hash_promptly()
    {
        var path = Write("huge.bin", new byte[256 * 1024 * 1024]);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(30));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Inspector().InspectFileAsync(path, cts.Token));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Cancellation took {sw.Elapsed}.");
    }

    [Fact]
    public void Format_identification_ignores_misleading_extensions()
    {
        Assert.Equal(FileFormat.PortableExecutable, FormatIdentifier.Identify(PeBuilder.Plain().Build(), 10, "notes.txt"));
        Assert.Equal(FileFormat.PowerShellScript, FormatIdentifier.Identify("Write-Host hi"u8, 13, "a.ps1"));
        Assert.Equal(FileFormat.BatchScript, FormatIdentifier.Identify("@echo off"u8, 9, "a.CMD"));
        Assert.Equal(FileFormat.JavaScript, FormatIdentifier.Identify("var a=1;"u8, 8, "a.js"));
        Assert.Equal(FileFormat.Text, FormatIdentifier.Identify("hello"u8, 5, "a.exe"));
        Assert.Equal(FileFormat.SevenZip, FormatIdentifier.Identify([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4], 8, "a.zip"));
        Assert.Equal(FileFormat.OleCompoundDocument, FormatIdentifier.Identify([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], 8, "a.doc"));
        Assert.Equal(FileFormat.Unknown, FormatIdentifier.Identify([0, 1, 2, 3, 0, 9], 6, null));
        Assert.Equal(FileFormat.Empty, FormatIdentifier.Identify([], 0, "a.exe"));
    }

    private static byte[] Zip(params (string Name, byte[] Data)[] entries)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, data) in entries)
            {
                using var s = zip.CreateEntry(name, CompressionLevel.Optimal).Open();
                s.Write(data);
            }
        }

        return ms.ToArray();
    }

    [Fact]
    public void Archive_members_are_inspected_and_detections_roll_up()
    {
        var eicar = Encoding.ASCII.GetBytes(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        var r = Inspector().InspectBytes("a.zip", Zip(("readme.txt", "hi"u8.ToArray()), ("inner/test.com", eicar)), Ct);
        Assert.Equal(FileFormat.Zip, r.Format);
        Assert.Equal(2, r.Children.Count);
        Assert.Equal(InspectionVerdict.Malicious, r.Verdict);
        var d = Assert.Single(r.Detections, x => x.RuleId == "archive.member-detection");
        Assert.Contains(r.Children, c => c.ScanId.ToString() == d.Evidence[0].Id);
    }

    [Fact]
    public void Nested_archives_stop_at_the_depth_limit()
    {
        var inner = Zip(("a.txt", "x"u8.ToArray()));
        var nested = Zip(("l2.zip", Zip(("l3.zip", inner))));
        var r = Inspector(new FileInspectorOptions { MaxArchiveDepth = 2 }).InspectBytes("l1.zip", nested, Ct);
        Assert.Equal(InspectionVerdict.Incomplete, r.Verdict);
        Assert.Contains("not fully inspected", r.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Too_many_members_hit_the_entry_limit()
    {
        var entries = Enumerable.Range(0, 20).Select(i => ($"f{i}.txt", "x"u8.ToArray())).ToArray();
        var r = Inspector(new FileInspectorOptions { MaxArchiveEntries = 5 }).InspectBytes("many.zip", Zip(entries), Ct);
        Assert.Equal(InspectionVerdict.Incomplete, r.Verdict);
        Assert.Equal(5, r.Children.Count);
        Assert.Contains("more than 5 members", Stage(r, InspectionStage.ArchiveInspection).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Decompression_bomb_ratio_is_refused()
    {
        var r = Inspector().InspectBytes("bomb.zip", Zip(("zeros.bin", new byte[8 * 1024 * 1024])), Ct);
        Assert.Equal(InspectionVerdict.Incomplete, r.Verdict);
        Assert.Contains(r.Findings, f => f.Id == "archive.compression-ratio");
        Assert.Empty(r.Children);
    }

    [Fact]
    public void Total_decompressed_budget_is_enforced()
    {
        var r = Inspector(new FileInspectorOptions { MaxArchiveTotalBytes = 1000 }).InspectBytes("t.zip", Zip(("a.bin", PeBuilder.Random(800)), ("b.bin", PeBuilder.Random(800, 9))), Ct);
        Assert.Equal(InspectionVerdict.Incomplete, r.Verdict);
        Assert.Single(r.Children);
    }

    [Fact]
    public void Archive_time_limit_is_enforced()
    {
        var r = Inspector(new FileInspectorOptions { ArchiveTimeout = TimeSpan.Zero }).InspectBytes("t.zip", Zip(("a.txt", "x"u8.ToArray())), Ct);
        Assert.Equal(InspectionVerdict.Incomplete, r.Verdict);
        Assert.Contains("exceeded", Stage(r, InspectionStage.ArchiveInspection).Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Path_traversal_member_names_are_flagged_and_nothing_is_extracted()
    {
        var before = Directory.GetFileSystemEntries(Path.GetTempPath()).Length;
        var r = Inspector().InspectBytes("slip.zip", Zip(("../../evil.txt", "x"u8.ToArray())), Ct);
        Assert.Contains(r.Findings, f => f.Id == "archive.path-traversal");
        Assert.False(File.Exists(Path.Combine(Path.GetTempPath(), "evil.txt")));
        _ = before;
    }

    [Fact]
    public void Corrupt_archive_fails_the_archive_stage()
    {
        var zip = Zip(("a.txt", "hello"u8.ToArray()));
        var r = Inspector().InspectBytes("bad.zip", zip.AsSpan(0, zip.Length / 2).ToArray(), Ct);
        Assert.Equal(InspectionVerdict.Incomplete, r.Verdict);
        Assert.Equal(StageStatus.Failed, Stage(r, InspectionStage.ArchiveInspection).Status);
    }

    [Fact]
    public async Task Results_persist_with_members_and_detections()
    {
        var dbDir = Directory.CreateTempSubdirectory("luav-db-").FullName;
        try
        {
            var db = new LuavDatabase(Path.Combine(dbDir, "t.db"));
            Assert.True((await db.InitializeAsync(Ct)).IsSuccess);
            var store = new SqliteInspectionStore(db);
            // A harmless fixture made "known bad" through the local hash list (no malware-like bytes on disk).
            var fixture = "LUAV-FIXTURE-KNOWN-HASH"u8.ToArray();
            var hashes = new HashIntelligence();
            hashes.Add(new KnownHash(Convert.ToHexStringLower(SHA256.HashData(fixture)), "LUAV test fixture", "test-fixture", Malicious: true));
            using var service = new InspectionService(new FileInspector(new FileInspectorOptions(), hashes), store);
            var path = Write("pack.zip", Zip(("a.txt", "x"u8.ToArray()), ("t.bin", fixture)));
            var r = await service.InspectAsync(path, Ct);
            Assert.Equal(StageStatus.Completed, Stage(r, InspectionStage.Persistence).Status);

            var top = Assert.Single(await store.GetRecentAsync(10, Ct));
            Assert.Equal(r.ScanId, top.ScanId);
            Assert.Equal(InspectionVerdict.Malicious, top.Verdict);
            Assert.Equal(r.File!.Sha256, top.Sha256);
            Assert.Equal(FileInspector.EngineVersion, top.EngineVersion);
            Assert.Equal(r.RuleSetVersion, top.RuleSetVersion);
            Assert.Contains(top.Detections, d => d.RuleId == "archive.member-detection");
            Assert.Contains("\"stage\":\"Hashing\"", top.StagesJson, StringComparison.Ordinal);

            var member = await store.GetAsync(r.Children.Single(c => c.Verdict == InspectionVerdict.Malicious).ScanId, Ct);
            Assert.Equal(r.ScanId, member!.ParentScanId);
            Assert.Contains(member.Detections, d => d.RuleId == "hash.known-indicator");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(dbDir, recursive: true);
        }
    }
}