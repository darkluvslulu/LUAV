using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

using LUAV.Domain.Inspection;

using Microsoft.Win32.SafeHandles;

namespace LUAV.Windows.Security;

/// <summary>How certificate revocation is checked.</summary>
public enum RevocationMode
{
    /// <summary>No revocation check; results say so.</summary>
    None,

    /// <summary>Use only revocation data already cached on this machine (no network). Default.</summary>
    CacheOnly,

    /// <summary>Allow the trust provider to fetch CRL/OCSP data over the network.</summary>
    Online,
}

/// <summary>
/// Authenticode verification with the Windows trust provider (<c>WinVerifyTrust</c>, WINTRUST_ACTION_GENERIC_VERIFY_V2).
/// Checks the embedded signature first, then the system catalogs (most Windows binaries are catalog-signed and carry no
/// embedded signature). The open handle the engine hashed is passed to the provider, so it verifies those bytes.
/// Revocation is reported as checked only when the provider actually completed a revocation check.
/// </summary>
public sealed unsafe partial class AuthenticodeVerifier(RevocationMode revocation = RevocationMode.CacheOnly) : ISignatureVerifier
{
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdRevokeWholeChain = 1;
    private const uint WtdChoiceFile = 1;
    private const uint WtdChoiceCatalog = 2;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x1000;
    private const uint WtdRevocationCheckChainExcludeRoot = 0x80;
    private const uint WtdRevocationCheckNone = 0x10;

    private const int TrustENoSignature = unchecked((int)0x800B0100);
    private const int TrustESubjectFormUnknown = unchecked((int)0x800B0003);
    private const int TrustEProviderUnknown = unchecked((int)0x800B0001);
    private const int TrustEBadDigest = unchecked((int)0x80096010);
    private const int TrustESubjectNotTrusted = unchecked((int)0x800B0004);
    private const int TrustEExplicitDistrust = unchecked((int)0x800B0111);
    private const int CertERevoked = unchecked((int)0x800B010C);
    private const int CertEExpired = unchecked((int)0x800B0101);
    private const int CertEUntrustedRoot = unchecked((int)0x800B0109);
    private const int CertEChaining = unchecked((int)0x800B010A);
    private const int CertEUntrustedTestRoot = unchecked((int)0x800B010D);
    private const int CertERevocationFailure = unchecked((int)0x800B010E);
    private const int CryptERevocationOffline = unchecked((int)0x80092013);
    private const int CryptENoRevocationCheck = unchecked((int)0x80092012);
    private const int CryptESecuritySettings = unchecked((int)0x80092026);

    /// <inheritdoc/>
    public SignatureInfo Verify(SafeFileHandle handle, string path, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(handle);
        ct.ThrowIfCancellationRequested();
        var embedded = VerifyFile(handle, path, revocation);
        if (embedded.Code is not (TrustENoSignature or TrustESubjectFormUnknown or TrustEProviderUnknown))
        {
            return embedded.Info;
        }

        var catalog = VerifyCatalog(handle, path);
        if (catalog is not null)
        {
            return catalog;
        }

        return new SignatureInfo(SignatureStatus.NotSigned, SignatureLocation.None, null, null, null, null, false, Hex(embedded.Code),
            embedded.Code == TrustENoSignature ? "No embedded signature and no system catalog entry." : "The trust provider does not support this file type; no catalog entry.");
    }

    private (int Code, SignatureInfo Info) VerifyFile(SafeFileHandle handle, string path, RevocationMode mode)
    {
        fixed (char* p = path)
        {
            var file = new WintrustFileInfo { CbStruct = (uint)sizeof(WintrustFileInfo), FilePath = p, File = handle.DangerousGetHandle() };
            var data = NewData(mode, WtdChoiceFile, &file);
            return Run(&data, SignatureLocation.Embedded, mode, retry: m => VerifyFile(handle, path, m).Info);
        }
    }

    private SignatureInfo? VerifyCatalog(SafeFileHandle handle, string path)
    {
        foreach (var algorithm in new[] { "SHA256", null })
        {
            if (!CryptCATAdminAcquireContext2(out var admin, null, algorithm, 0, 0))
            {
                continue;
            }

            try
            {
                uint size = 0;
                CryptCATAdminCalcHashFromFileHandle2(admin, handle.DangerousGetHandle(), ref size, null, 0);
                if (size is 0 or > 128)
                {
                    continue;
                }

                var hash = new byte[size];
                fixed (byte* h = hash)
                {
                    if (!CryptCATAdminCalcHashFromFileHandle2(admin, handle.DangerousGetHandle(), ref size, h, 0))
                    {
                        continue;
                    }

                    nint previous = 0;
                    var catInfo = CryptCATAdminEnumCatalogFromHash(admin, h, size, 0, ref previous);
                    if (catInfo == 0)
                    {
                        continue;
                    }

                    try
                    {
                        var info = new CatalogInfo { CbStruct = (uint)sizeof(CatalogInfo) };
                        if (!CryptCATCatalogInfoFromContext(catInfo, ref info, 0))
                        {
                            continue;
                        }

                        var catalogPath = new string(info.CatalogFile);
                        var tag = Convert.ToHexString(hash);
                        fixed (char* cp = catalogPath)
                        fixed (char* tp = tag)
                        fixed (char* mp = path)
                        {
                            var cat = new WintrustCatalogInfo
                            {
                                CbStruct = (uint)sizeof(WintrustCatalogInfo),
                                CatalogFilePath = cp,
                                MemberTag = tp,
                                MemberFilePath = mp,
                                MemberFile = handle.DangerousGetHandle(),
                                CalculatedFileHash = h,
                                CbCalculatedFileHash = size,
                                CatAdmin = admin,
                            };
                            var result = RunCatalog(cat, revocation);
                            return result with { Detail = $"{result.Detail} Catalog: {Path.GetFileName(catalogPath)}." };
                        }
                    }
                    finally
                    {
                        CryptCATAdminReleaseCatalogContext(admin, catInfo, 0);
                    }
                }
            }
            finally
            {
                CryptCATAdminReleaseContext(admin, 0);
            }
        }

        return null;
    }

    private static SignatureInfo RunCatalog(WintrustCatalogInfo cat, RevocationMode mode)
    {
        var copy = cat;
        var data = NewData(mode, WtdChoiceCatalog, &copy);
        return Run(&data, SignatureLocation.Catalog, mode, retry: m => RunCatalog(cat, m)).Info;
    }

    /// <summary>
    /// Maps a WinVerifyTrust result to a status (revocation-unavailable codes are handled before this, by retrying
    /// without revocation). Public for tests.
    /// </summary>
    public static SignatureStatus Classify(int code) => code switch
    {
        0 => SignatureStatus.Valid,
        TrustENoSignature or TrustESubjectFormUnknown or TrustEProviderUnknown => SignatureStatus.NotSigned,
        TrustEBadDigest => SignatureStatus.Invalid,
        CertERevoked => SignatureStatus.Revoked,
        CertEExpired => SignatureStatus.Expired,
        CertEUntrustedRoot or CertEChaining or CertEUntrustedTestRoot or TrustEExplicitDistrust or TrustESubjectNotTrusted or CryptESecuritySettings => SignatureStatus.Untrusted,
        _ when IsMalformedSignature(code) => SignatureStatus.Invalid,
        _ => SignatureStatus.Incomplete,
    };

    // Signature data that cannot be decoded: ASN.1 errors (CRYPT_E_ASN1_*), CRYPT_E_BAD_ENCODE and CRYPT_E_BAD_MSG.
    // Other 0x8009xxxx codes are file, key or provider errors and say nothing about the signature.
    private static bool IsMalformedSignature(int code) =>
        (uint)code is (>= 0x8009_3100 and <= 0x8009_31FF) or 0x8009_2002 or 0x8009_200D;

    private static WintrustData NewData(RevocationMode mode, uint choice, void* union) => new()
    {
        CbStruct = (uint)sizeof(WintrustData),
        UiChoice = WtdUiNone,
        RevocationChecks = mode == RevocationMode.None ? WtdRevokeNone : WtdRevokeWholeChain,
        UnionChoice = choice,
        Union = union,
        StateAction = WtdStateActionVerify,
        ProvFlags = mode switch
        {
            RevocationMode.None => WtdRevocationCheckNone,
            RevocationMode.CacheOnly => WtdCacheOnlyUrlRetrieval | WtdRevocationCheckChainExcludeRoot,
            _ => WtdRevocationCheckChainExcludeRoot,
        },
    };

    private static (int Code, SignatureInfo Info) Run(WintrustData* data, SignatureLocation location, RevocationMode mode, Func<RevocationMode, SignatureInfo>? retry)
    {
        var action = GenericVerifyV2;
        var code = WinVerifyTrust(-1, &action, data);
        (string? publisher, string? issuer, string? thumbprint, DateTimeOffset? timestamp) signer = default;
        try
        {
            signer = ReadSigner(data->StateData);
        }
        finally
        {
            data->StateAction = WtdStateActionClose;
            _ = WinVerifyTrust(-1, &action, data);
        }

        SignatureInfo Info(SignatureStatus status, bool revocationChecked, string detail) =>
            new(status, location, signer.publisher, signer.issuer, signer.thumbprint, signer.timestamp, revocationChecked, Hex(code), detail);

        switch (code)
        {
            case 0:
                return (code, Info(SignatureStatus.Valid, mode != RevocationMode.None,
                    mode == RevocationMode.None ? "Signature and chain valid; revocation not checked (disabled)." : $"Signature and chain valid; revocation checked ({mode})."));
            case CertERevocationFailure or CryptERevocationOffline or CryptENoRevocationCheck when retry is not null:
                {
                    // Revocation status could not be obtained: verify everything else, and say revocation was not checked.
                    var without = retry(RevocationMode.None);
                    return (code, without with
                    {
                        RevocationChecked = false,
                        TrustProviderCode = Hex(code),
                        Detail = without.Status == SignatureStatus.Valid
                            ? $"Signature and chain valid; revocation status unavailable ({(mode == RevocationMode.CacheOnly ? "not cached, network not used" : "offline")})."
                            : without.Detail,
                    });
                }

            case TrustENoSignature or TrustESubjectFormUnknown or TrustEProviderUnknown:
                return (code, Info(SignatureStatus.NotSigned, false, "No signature."));
            case TrustEBadDigest:
                return (code, Info(SignatureStatus.Invalid, false, "The file's hash does not match its signature (modified after signing)."));
            case CertERevoked:
                return (code, Info(SignatureStatus.Revoked, true, "The signing certificate has been revoked."));
            case CertEExpired:
                return (code, Info(SignatureStatus.Expired, false, "The signing certificate has expired and the signature has no valid timestamp."));
            case CertEUntrustedRoot or CertEChaining or CertEUntrustedTestRoot:
                return (code, Info(SignatureStatus.Untrusted, false, "The certificate chain does not end in a trusted root."));
            case TrustEExplicitDistrust or TrustESubjectNotTrusted or CryptESecuritySettings:
                return (code, Info(SignatureStatus.Untrusted, false, "The publisher or certificate is distrusted by local policy."));
            default:
                return (IsMalformedSignature(code)
                    ? (code, Info(SignatureStatus.Invalid, false, $"Malformed signature data ({Hex(code)})."))
                    : (code, Info(SignatureStatus.Incomplete, false, $"Trust provider returned {Hex(code)}; no conclusion.")));
        }
    }

    private static (string?, string?, string?, DateTimeOffset?) ReadSigner(nint state)
    {
        if (state == 0)
        {
            return default;
        }

        var provider = WTHelperProvDataFromStateData(state);
        if (provider == 0)
        {
            return default;
        }

        var sgnr = (CryptProviderSgnr*)WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if (sgnr == null || sgnr->CertChainCount == 0 || sgnr->CertChain == null || sgnr->CertChain->Cert == 0)
        {
            return default;
        }

        using var cert = new X509Certificate2(sgnr->CertChain->Cert);
        DateTimeOffset? timestamp = null;
        if (sgnr->CounterSignerCount > 0 && sgnr->CounterSigners != null)
        {
            var ft = ((long)sgnr->CounterSigners->VerifyAsOfHigh << 32) | sgnr->CounterSigners->VerifyAsOfLow;
            timestamp = DateTimeOffset.FromFileTime(ft);
        }

        return (cert.GetNameInfo(X509NameType.SimpleName, false), cert.GetNameInfo(X509NameType.SimpleName, true), cert.Thumbprint, timestamp);
    }

    private static string Hex(int code) => $"0x{code:X8}";

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustFileInfo
    {
        public uint CbStruct;
        public char* FilePath;
        public nint File;
        public Guid* KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustCatalogInfo
    {
        public uint CbStruct;
        public uint CatalogVersion;
        public char* CatalogFilePath;
        public char* MemberTag;
        public char* MemberFilePath;
        public nint MemberFile;
        public byte* CalculatedFileHash;
        public uint CbCalculatedFileHash;
        public nint CatalogContext;
        public nint CatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustData
    {
        public uint CbStruct;
        public nint PolicyCallbackData;
        public nint SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public void* Union;
        public uint StateAction;
        public nint StateData;
        public char* UrlReference;
        public uint ProvFlags;
        public uint UiContext;
        public nint SignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint CbStruct;
        public fixed char CatalogFile[260];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptProviderCert
    {
        public uint CbStruct;
        public nint Cert;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptProviderSgnr
    {
        public uint CbStruct;
        public uint VerifyAsOfLow; // FILETIME: two DWORDs, 4-byte aligned
        public uint VerifyAsOfHigh;
        public uint CertChainCount;
        public CryptProviderCert* CertChain;
        public uint SignerType;
        public nint Signer;
        public uint Error;
        public uint CounterSignerCount;
        public CryptProviderSgnr* CounterSigners;
        public nint ChainContext;
    }

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int WinVerifyTrust(nint hwnd, Guid* action, WintrustData* data);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint WTHelperProvDataFromStateData(nint state);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint WTHelperGetProvSignerFromChain(nint provider, uint signerIndex, int counterSigner, uint counterSignerIndex);

    [LibraryImport("wintrust.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminAcquireContext2(out nint admin, Guid* subsystem, string? hashAlgorithm, nint strongHashPolicy, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminCalcHashFromFileHandle2(nint admin, nint file, ref uint size, byte* hash, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CryptCATAdminEnumCatalogFromHash(nint admin, byte* hash, uint size, uint flags, ref nint previous);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATCatalogInfoFromContext(nint catInfo, ref CatalogInfo info, uint flags);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminReleaseCatalogContext(nint admin, nint catInfo, uint flags);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminReleaseContext(nint admin, uint flags);
}

/// <summary>File id and volume serial from <c>GetFileInformationByHandleEx(FileIdInfo)</c>, link count from <c>GetFileInformationByHandle</c>.</summary>
public sealed unsafe partial class FileSystemInspector : IFileSystemInspector
{
    private const int FileIdInfoClass = 0x12;

    /// <inheritdoc/>
    public FileSystemId? GetId(SafeFileHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);
        FileIdInfo info;
        if (!GetFileInformationByHandleEx(handle, FileIdInfoClass, &info, (uint)sizeof(FileIdInfo)))
        {
            return null;
        }

        ByHandleFileInformation basic;
        var links = GetFileInformationByHandle(handle, &basic) ? basic.NumberOfLinks : 0u;
        var id = new ReadOnlySpan<byte>(info.FileId, 16);
        return new FileSystemId(info.VolumeSerialNumber, Convert.ToHexStringLower(id), links);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdInfo
    {
        public ulong VolumeSerialNumber;
        public fixed byte FileId[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public fixed uint Times[6]; // three FILETIMEs (4-byte aligned)
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass, void* info, uint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(SafeFileHandle file, ByHandleFileInformation* info);
}