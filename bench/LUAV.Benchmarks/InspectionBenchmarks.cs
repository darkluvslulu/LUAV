using System.Security.Cryptography;

using BenchmarkDotNet.Attributes;

using LUAV.Detection.Inspection;
using LUAV.Detection.Pe;
using LUAV.Detection.Rules;
using LUAV.Domain.Inspection;
using LUAV.Tests.Unit.Fixtures;
using LUAV.Windows.Security;

namespace LUAV.Benchmarks;

/// <summary>Static inspection costs: hashing throughput, PE parsing, signature verification and full inspection.</summary>
[MemoryDiagnoser]
[ShortRunJob]
public class InspectionBenchmarks
{
    private const int HashBytes = 32 * 1024 * 1024;
    private readonly AuthenticodeVerifier _verifier = new();
    private byte[] _data = [];
    private byte[] _pe = [];
    private string _peFile = string.Empty;
    private string _signed = string.Empty;
    private FileInspector _inspector = null!;

    [GlobalSetup]
    public void Setup()
    {
        _data = PeBuilder.Random(HashBytes);
        _pe = PeBuilder.Plain().Build();
        _peFile = Path.Combine(Path.GetTempPath(), "luav-bench-plain.exe");
        File.WriteAllBytes(_peFile, _pe);
        _signed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        var hashes = new HashIntelligence();
        _inspector = new FileInspector(new FileInspectorOptions(), hashes, BuiltInRules.Create(hashes), signatures: _verifier, fileSystem: new FileSystemInspector());
    }

    [GlobalCleanup]
    public void Cleanup() => File.Delete(_peFile);

    /// <summary>SHA-256 of 32 MB in memory (divide 32 MB by the mean for MB/s).</summary>
    [Benchmark]
    public byte[] Sha256_32MB() => SHA256.HashData(_data);

    /// <summary>SHA-512 of 32 MB in memory.</summary>
    [Benchmark]
    public byte[] Sha512_32MB() => SHA512.HashData(_data);

    /// <summary>PE parse of a small image with entropy.</summary>
    [Benchmark]
    public int PeParse() => PeParser.Parse(new MemoryByteSource(_pe), CancellationToken.None).Sections.Count;

    /// <summary>WinVerifyTrust on an embedded-signed binary (cache-only revocation).</summary>
    [Benchmark]
    public SignatureStatus VerifySignature()
    {
        using var h = File.OpenHandle(_signed);
        return _verifier.Verify(h, _signed, CancellationToken.None).Status;
    }

    /// <summary>Full pipeline on a small PE file on disk (open, hash, parse, signature, rules, stability check).</summary>
    [Benchmark]
    public InspectionVerdict InspectSmallPe() => _inspector.InspectFileAsync(_peFile, CancellationToken.None).GetAwaiter().GetResult().Verdict;
}