using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using LUAV.Detection.Inspection;
using LUAV.Detection.Rules;
using LUAV.Domain.Inspection;
using LUAV.Windows.Security;

using Microsoft.Win32.SafeHandles;

namespace LUAV.Tests.Windows;

/// <summary>
/// Real WinVerifyTrust results against files on this machine. Needs Windows, not administrator rights. Revocation is
/// cache-only, so these tests never depend on network access.
/// </summary>
[Trait("Category", "Integration")]
public sealed class AuthenticodeVerifierTests : IDisposable
{
    private static readonly string EmbeddedSigned = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
    private static readonly string? CatalogSigned = FindCatalogOnlyFile();
    private readonly string _dir = Directory.CreateTempSubdirectory("luav-sig-").FullName;
    private readonly AuthenticodeVerifier _verifier = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private SignatureInfo Verify(string path)
    {
        using SafeFileHandle h = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return _verifier.Verify(h, path, Ct);
    }

    [Fact]
    public void Embedded_signature_is_valid_with_publisher()
    {
        Assert.SkipUnless(File.Exists(EmbeddedSigned), "dotnet.exe not installed in Program Files.");
        var s = Verify(EmbeddedSigned);
        Assert.True(s.Status == SignatureStatus.Valid, $"{s.Status} {s.Location} {s.TrustProviderCode} {s.Detail}");
        Assert.Equal(SignatureLocation.Embedded, s.Location);
        Assert.False(string.IsNullOrWhiteSpace(s.Publisher));
        Assert.Contains("Microsoft", s.Issuer, StringComparison.Ordinal);
        Assert.Equal(40, s.Thumbprint?.Length);
        Assert.Equal("0x00000000", s.TrustProviderCode);
    }

    [Fact]
    public void Catalog_signed_system_file_is_valid()
    {
        Assert.SkipWhen(CatalogSigned is null, "No System32 executable without an embedded signature found.");
        var s = Verify(CatalogSigned!);
        Assert.True(s.Status == SignatureStatus.Valid, $"{s.Status} {s.Location} {s.TrustProviderCode} {s.Detail}");
        Assert.Equal(SignatureLocation.Catalog, s.Location);
        Assert.Contains("Catalog:", s.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Tampered_copy_of_a_signed_binary_is_invalid()
    {
        Assert.SkipUnless(File.Exists(EmbeddedSigned), "dotnet.exe not installed in Program Files.");
        var copy = Path.Combine(_dir, "tampered.exe");
        var bytes = File.ReadAllBytes(EmbeddedSigned);
        bytes[0x1000] ^= 0xFF; // inside the first section: covered by the Authenticode hash
        File.WriteAllBytes(copy, bytes);
        var s = Verify(copy);
        Assert.Equal(SignatureStatus.Invalid, s.Status);
        Assert.Equal("0x80096010", s.TrustProviderCode);
    }

    [Fact]
    public void Unsigned_file_is_reported_as_not_signed()
    {
        var path = Path.Combine(_dir, "unsigned.exe");
        File.WriteAllBytes(path, MinimalPe());
        var s = Verify(path);
        Assert.Equal(SignatureStatus.NotSigned, s.Status);
        Assert.Equal(SignatureLocation.None, s.Location);
        Assert.False(s.RevocationChecked);
    }

    [Fact]
    public void Self_signed_signature_is_untrusted()
    {
        // Sign a harmless PE with an in-memory self-signed certificate (never added to any certificate store) using
        // Windows PowerShell's Set-AuthenticodeSignature.
        var path = Path.Combine(_dir, "selfsigned.exe");
        File.WriteAllBytes(path, MinimalPe());
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=LUAV Test Untrusted Signer", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], critical: false));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var pfx = Path.Combine(_dir, "signer.pfx");
        File.WriteAllBytes(pfx, cert.Export(X509ContentType.Pfx, "luav-test"));

        var script = $"$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{pfx}', 'luav-test'); " +
                     $"$r = Set-AuthenticodeSignature -FilePath '{path}' -Certificate $c -HashAlgorithm SHA256; $r.Status";
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"), ["-NoProfile", "-NonInteractive", "-Command", script])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit(60_000);
        Assert.SkipWhen(p.ExitCode != 0 || new FileInfo(path).Length <= 0x400, $"Could not sign fixture: {output} {p.StandardError.ReadToEnd()}");

        var s = Verify(path);
        Assert.Equal(SignatureStatus.Untrusted, s.Status);
        Assert.Equal(SignatureLocation.Embedded, s.Location);
        Assert.Equal("LUAV Test Untrusted Signer", s.Publisher);
    }

    [Fact]
    public async Task Inspector_uses_the_verifier_and_reports_signature_context()
    {
        Assert.SkipUnless(File.Exists(EmbeddedSigned), "dotnet.exe not installed in Program Files.");
        var hashes = new HashIntelligence();
        var inspector = new FileInspector(new FileInspectorOptions(), hashes, BuiltInRules.Create(hashes), signatures: _verifier, fileSystem: new FileSystemInspector());
        var r = await inspector.InspectFileAsync(EmbeddedSigned, Ct);
        Assert.Equal(SignatureStatus.Valid, r.Signature?.Status);
        Assert.NotNull(r.File?.FileSystemId);
        Assert.Contains(r.Stages, s => s.Stage == InspectionStage.SignatureVerification && s.Status == StageStatus.Completed);
        Assert.NotEqual(InspectionVerdict.Failed, r.Verdict);
    }

    [Fact]
    public void File_id_is_stable_across_handles_and_distinct_between_files()
    {
        var a = Path.Combine(_dir, "a.bin");
        var b = Path.Combine(_dir, "b.bin");
        File.WriteAllBytes(a, [1]);
        File.WriteAllBytes(b, [2]);
        var fs = new FileSystemInspector();
        FileSystemId? Id(string p)
        {
            using var h = File.OpenHandle(p);
            return fs.GetId(h);
        }

        Assert.Equal(Id(a), Id(a));
        Assert.NotEqual(Id(a)!.FileId, Id(b)!.FileId);
        Assert.Equal(1u, Id(a)!.LinkCount);
    }

    /// <summary>First System32 executable whose certificate table is empty (so it can only be catalog-signed).</summary>
    private static string? FindCatalogOnlyFile()
    {
        foreach (var path in Directory.EnumerateFiles(Environment.SystemDirectory, "*.exe").Order(StringComparer.OrdinalIgnoreCase).Take(400))
        {
            try
            {
                var b = File.ReadAllBytes(path);
                var lfanew = BitConverter.ToInt32(b, 0x3C);
                var magic = BitConverter.ToUInt16(b, lfanew + 24);
                var dir = lfanew + 24 + (magic == 0x20B ? 112 : 96) + 32;
                if (BitConverter.ToUInt32(b, dir + 4) == 0)
                {
                    return path;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                // Unreadable or not a PE: try the next one.
            }
        }

        return null;
    }

    /// <summary>A minimal, valid, harmless PE32+ (one section with a single RET).</summary>
    private static byte[] MinimalPe()
    {
        var image = new byte[0x400];
        var s = image.AsSpan();
        s[0] = (byte)'M';
        s[1] = (byte)'Z';
        BitConverter.TryWriteBytes(s[0x3C..], 0x40);
        "PE\0\0"u8.CopyTo(s[0x40..]);
        BitConverter.TryWriteBytes(s[0x44..], (ushort)0x8664);
        BitConverter.TryWriteBytes(s[0x46..], (ushort)1);
        BitConverter.TryWriteBytes(s[0x54..], (ushort)240);
        BitConverter.TryWriteBytes(s[0x56..], (ushort)0x0022);
        var opt = 0x58;
        BitConverter.TryWriteBytes(s[opt..], (ushort)0x20B);
        BitConverter.TryWriteBytes(s[(opt + 16)..], 0x1000u);
        BitConverter.TryWriteBytes(s[(opt + 24)..], 0x1_4000_0000UL);
        BitConverter.TryWriteBytes(s[(opt + 32)..], 0x1000u);
        BitConverter.TryWriteBytes(s[(opt + 36)..], 0x200u);
        BitConverter.TryWriteBytes(s[(opt + 40)..], (ushort)6);
        BitConverter.TryWriteBytes(s[(opt + 56)..], 0x2000u);
        BitConverter.TryWriteBytes(s[(opt + 60)..], 0x200u);
        BitConverter.TryWriteBytes(s[(opt + 68)..], (ushort)3);
        BitConverter.TryWriteBytes(s[(opt + 108)..], 16u);
        var sec = opt + 240;
        ".text\0\0\0"u8.CopyTo(s[sec..]);
        BitConverter.TryWriteBytes(s[(sec + 8)..], 1u);
        BitConverter.TryWriteBytes(s[(sec + 12)..], 0x1000u);
        BitConverter.TryWriteBytes(s[(sec + 16)..], 0x200u);
        BitConverter.TryWriteBytes(s[(sec + 20)..], 0x200u);
        BitConverter.TryWriteBytes(s[(sec + 36)..], 0x6000_0020u);
        s[0x200] = 0xC3;
        return image;
    }
}
/// <summary>Audit: trust-provider result mapping (a detection depends on it).</summary>
[Trait("Category", "Security")]
public sealed class AuthenticodeClassificationTests
{
    // A provider error that is not about the signature itself must never be reported as an invalid (tampered) signature.
    [Theory]
    [InlineData(unchecked((int)0x80092003), SignatureStatus.Incomplete)] // CRYPT_E_FILE_ERROR
    [InlineData(unchecked((int)0x80096005), SignatureStatus.Incomplete)] // TRUST_E_TIME_STAMP
    [InlineData(unchecked((int)0x8009000F), SignatureStatus.Incomplete)] // NTE_EXISTS
    [InlineData(unchecked((int)0x80096010), SignatureStatus.Invalid)]    // TRUST_E_BAD_DIGEST
    [InlineData(unchecked((int)0x80093102), SignatureStatus.Invalid)]    // CRYPT_E_ASN1_BADTAG (malformed signature)
    [InlineData(unchecked((int)0x80092002), SignatureStatus.Invalid)]    // CRYPT_E_BAD_ENCODE
    [InlineData(unchecked((int)0x800B0100), SignatureStatus.NotSigned)]  // TRUST_E_NOSIGNATURE
    [InlineData(unchecked((int)0x800B010C), SignatureStatus.Revoked)]    // CERT_E_REVOKED
    [InlineData(unchecked((int)0x800B0109), SignatureStatus.Untrusted)]  // CERT_E_UNTRUSTEDROOT
    [InlineData(0, SignatureStatus.Valid)]
    public void Trust_provider_codes_map_conservatively(int code, SignatureStatus expected) =>
        Assert.Equal(expected, AuthenticodeVerifier.Classify(code));
}