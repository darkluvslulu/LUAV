using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

using LUAV.Detection.Inspection;
using LUAV.Detection.Pe;
using LUAV.Detection.Rules;
using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;
using LUAV.Storage.Sqlite;
using LUAV.Tests.Unit.Fixtures;

using Microsoft.Data.Sqlite;

namespace LUAV.Tests.Unit;

/// <summary>Counts every byte read through it (for read-amplification checks).</summary>
internal sealed class CountingSource(byte[] data) : ByteSource
{
    public long BytesRead { get; private set; }

    public override long Length => data.Length;

    protected override int ReadCore(long offset, Span<byte> buffer)
    {
        data.AsSpan((int)offset, buffer.Length).CopyTo(buffer);
        BytesRead += buffer.Length;
        return buffer.Length;
    }
}

/// <summary>Regression tests for defects found in the M5 security and correctness audit.</summary>
[Trait("Category", "Security")]
public sealed class M5AuditTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("luav-audit-").FullName;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static FileInspector Inspector(FileInspectorOptions? options = null, params IStaticRule[] extra)
    {
        var hashes = new HashIntelligence();
        return new FileInspector(options ?? new FileInspectorOptions(), hashes, [.. BuiltInRules.Create(hashes), .. extra]);
    }

    // A1. Executable means IMAGE_SCN_MEM_EXECUTE. CNT_CODE alone does not make memory executable; treating it as such
    // turned a writable "contains code" section into a writable+executable false positive.
    [Fact]
    public void Code_flag_without_execute_permission_is_not_executable()
    {
        var pe = PeParser.Parse(new MemoryByteSource(new PeBuilder()
            .Section(".text", PeBuilder.Code | PeBuilder.Execute | PeBuilder.Read, [0xC3])
            .Section(".code2", PeBuilder.Code | PeBuilder.Read | PeBuilder.Write, PeBuilder.Filler(0x200, 1)).Build()), Ct);
        Assert.False(pe.Sections[1].Executable);
        Assert.DoesNotContain(pe.Anomalies, a => a.Code == "pe.sections.writable_executable");
    }

    // A2. Entropy must not re-read the same bytes once per overlapping section (read amplification on hostile input).
    [Fact]
    public void Entropy_reads_are_budgeted_across_overlapping_sections()
    {
        var b = new PeBuilder();
        for (var i = 0; i < 90; i++)
        {
            b.Section($".s{i}", PeBuilder.InitData | PeBuilder.Read, i == 0 ? PeBuilder.Random(2 * 1024 * 1024) : [1]);
        }

        var image = b.Build();
        // Point every section's raw data at the first section's 2 MB.
        var first = BitConverter.ToUInt32(image, b.SectionTableOffset + 20);
        for (var i = 1; i < 90; i++)
        {
            PeBuilder.U32(image, b.SectionTableOffset + (i * 40) + 20, first);
            PeBuilder.U32(image, b.SectionTableOffset + (i * 40) + 16, 2 * 1024 * 1024);
        }

        var src = new CountingSource(image);
        var pe = PeParser.Parse(src, Ct);
        Assert.True(src.BytesRead <= (3L * image.Length) + (1024 * 1024), $"Read {src.BytesRead:N0} bytes for a {image.Length:N0}-byte file.");
        Assert.Contains(pe.Sections, s => s.Entropy is null);
    }

    // A3. With writers denied the file is held without FILE_SHARE_DELETE, and Windows then refuses to rename any
    // folder above it, so the path cannot be re-pointed mid-inspection. The stability check relies on this; pin it.
    [Fact]
    public void Parent_folder_cannot_be_renamed_while_the_file_is_held_with_writers_denied()
    {
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "box")).FullName;
        var path = Path.Combine(folder, "a.exe");
        File.WriteAllBytes(path, PeBuilder.Plain().Build());
        using (File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.ThrowsAny<Exception>(() => Directory.Move(folder, folder + "-moved"));
        }

        Directory.Move(folder, folder + "-moved"); // Allowed again once the handle is closed.
    }

    // A4. Evidence must resolve inside the same result: a finding id, the file's SHA-256, or a member scan id.
    [Fact]
    public async Task Every_detection_references_evidence_that_exists_in_the_result()
    {
        var eicar = Encoding.ASCII.GetBytes(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        var odd = new PeBuilder { EntryPointOverride = 0x0090_0000 }
            .Section(".text", PeBuilder.Code | PeBuilder.Execute | PeBuilder.Read | PeBuilder.Write, PeBuilder.Random(0x2000))
            .Imports("KERNEL32.dll", "LoadLibraryA", "GetProcAddress").Build();
        var results = new List<InspectionResult>
        {
            Inspector().InspectBytes("eicar.com", eicar, Ct),
            await Inspector().InspectFileAsync(Write("odd.exe", odd), Ct),
            Inspector().InspectBytes("z.zip", Zip(("e.com", eicar)), Ct),
        };

        foreach (var r in results)
        {
            Assert.NotEmpty(r.Detections);
            foreach (var e in r.Detections.SelectMany(d => d.Evidence))
            {
                var resolves = e.Kind switch
                {
                    EvidenceKind.InspectionFinding => r.Findings.Any(f => f.Id == e.Id),
                    EvidenceKind.FileContent => e.Id == r.File?.Sha256,
                    EvidenceKind.ArchiveMember => r.Children.Any(c => c.ScanId.ToString() == e.Id),
                    _ => false,
                };
                Assert.True(resolves, $"{r.Path}: evidence {e.Kind}:{e.Id} does not resolve in the result.");
            }
        }
    }

    // A5. A ZIP whose end-of-central-directory record declares an enormous directory must be refused before .NET
    // materialises every entry in memory.
    [Fact]
    public void Oversized_central_directory_is_refused_before_it_is_read()
    {
        var eocd = new byte[22];
        BitConverter.TryWriteBytes(eocd.AsSpan(0), 0x06054B50u);
        BitConverter.TryWriteBytes(eocd.AsSpan(8), (ushort)0xFFFE);
        BitConverter.TryWriteBytes(eocd.AsSpan(10), (ushort)0xFFFE);
        BitConverter.TryWriteBytes(eocd.AsSpan(12), 200u * 1024 * 1024);
        BitConverter.TryWriteBytes(eocd.AsSpan(16), 0u);
        byte[] fake = [.. "PK\u0003\u0004"u8, .. new byte[100], .. eocd];
        var r = Inspector(new FileInspectorOptions { MaxArchiveEntries = 1000 }).InspectBytes("big.zip", fake, Ct);
        var stage = Assert.Single(r.Stages, s => s.Stage == InspectionStage.ArchiveInspection);
        Assert.Equal(StageStatus.LimitReached, stage.Status);
        Assert.Contains("central directory", stage.Detail, StringComparison.Ordinal);
    }

    // A6. Unsupported compression methods must be reported, not crash the inspection.
    [Fact]
    public void Unsupported_compression_method_is_reported_not_thrown()
    {
        var zip = Zip(("a.txt", Encoding.ASCII.GetBytes(new string('a', 5000))));
        // Patch the method (deflate = 8) to LZMA (14) in the local header (offset 8) and central directory (offset 10).
        PeBuilder.U16(zip, 8, 14);
        var cd = zip.AsSpan().LastIndexOf("PK\u0001\u0002"u8);
        PeBuilder.U16(zip, cd + 10, 14);
        var r = Inspector().InspectBytes("lzma.zip", zip, Ct);
        Assert.NotEqual(InspectionVerdict.Clean, r.Verdict);
        Assert.NotEqual(StageStatus.Completed, Assert.Single(r.Stages, s => s.Stage == InspectionStage.ArchiveInspection).Status);
    }

    // A7. Storage must never silently drop members of a large archive.
    [Fact]
    public async Task Storage_reports_members_it_did_not_store()
    {
        var dbDir = Directory.CreateTempSubdirectory("luav-db-").FullName;
        try
        {
            var db = new LuavDatabase(Path.Combine(dbDir, "t.db"));
            Assert.True((await db.InitializeAsync(Ct)).IsSuccess);
            var store = new SqliteInspectionStore(db);
            var child = Inspector().InspectBytes("m.txt", "x"u8.ToArray(), Ct);
            var top = Inspector().InspectBytes("big.zip", Zip(("a.txt", "x"u8.ToArray())), Ct);
            top = top with { Children = [.. Enumerable.Range(0, SqliteInspectionStore.MaxRowsPerResult + 5).Select(_ => child with { ScanId = Guid.CreateVersion7() })] };
            var saved = await store.AddAsync(top, Ct);
            Assert.False(saved.IsSuccess);
            Assert.Equal("storage.inspection.partial", saved.Error!.Code);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(dbDir, recursive: true);
        }
    }

    // A8. Foreign keys are enforced for inspection detections (no orphan rows).
    [Fact]
    public async Task Detection_rows_cannot_reference_a_missing_inspection()
    {
        var dbDir = Directory.CreateTempSubdirectory("luav-db-").FullName;
        try
        {
            var db = new LuavDatabase(Path.Combine(dbDir, "t.db"));
            Assert.True((await db.InitializeAsync(Ct)).IsSuccess);
            await using var c = await db.OpenAsync(Ct);
            await using var cmd = c.CreateCommand();
            cmd.CommandText = "INSERT INTO inspection_detections VALUES ('nope',0,'r',1,'c',1,0.5,'e','[]')";
            var ex = await Assert.ThrowsAsync<SqliteException>(() => cmd.ExecuteNonQueryAsync(Ct));
            Assert.Equal(19, ex.SqliteErrorCode); // SQLITE_CONSTRAINT
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(dbDir, recursive: true);
        }
    }

    // A10. A long name in the reviewed hash list must not turn a definitive hash match into a rule failure.
    [Fact]
    public void Long_hash_list_names_do_not_break_the_detection()
    {
        var data = "LUAV-AUDIT-LONG-NAME"u8.ToArray();
        var hashes = new HashIntelligence();
        hashes.Add(new KnownHash(Convert.ToHexStringLower(SHA256.HashData(data)), new string('n', 2000), "test-fixture", Malicious: true));
        var r = new FileInspector(new FileInspectorOptions(), hashes).InspectBytes("x.bin", data, Ct);
        Assert.Equal(InspectionVerdict.Malicious, r.Verdict);
    }

    private string Write(string name, byte[] data)
    {
        var p = Path.Combine(_dir, name);
        File.WriteAllBytes(p, data);
        return p;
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

}