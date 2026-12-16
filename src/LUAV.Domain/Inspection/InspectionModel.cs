using LUAV.Domain.Detection;

namespace LUAV.Domain.Inspection;

/// <summary>
/// Outcome of inspecting one file. Only <see cref="Clean"/> means "inspected and nothing found"; every other value
/// carries a reason, and none of Unknown/Unsupported/Failed/Incomplete may be shown or counted as clean.
/// </summary>
public enum InspectionVerdict
{
    /// <summary>Every applicable stage completed and no indicator was found.</summary>
    Clean,

    /// <summary>Independent indicators were found, but not enough for a malicious conclusion.</summary>
    Suspicious,

    /// <summary>A direct, high-confidence match (known hash, malicious-verdict rule, test file).</summary>
    Malicious,

    /// <summary>Fully inspected, with a weak indicator that supports neither clean nor suspicious.</summary>
    Unknown,

    /// <summary>The file was read and hashed, but its format has no analysers beyond hashing and rules.</summary>
    Unsupported,

    /// <summary>The file could not be read or hashed (missing, locked, invalid path, I/O failure).</summary>
    Failed,

    /// <summary>One or more analysis stages failed, were cut short by a limit, or the file changed during inspection.</summary>
    Incomplete,
}

// Enum members below are self-describing names; documenting each adds nothing.
#pragma warning disable CS1591

/// <summary>File formats identified from content (and, for scripts, the extension).</summary>
public enum FileFormat
{
    Unknown,
    Empty,
    PortableExecutable,
    PowerShellScript,
    BatchScript,
    JavaScript,
    VBScript,
    Zip,
    OfficeOpenXml,
    Gzip,
    SevenZip,
    Rar,
    Cab,
    Pdf,
    OleCompoundDocument,
    Rtf,
    Text,
}

/// <summary>Pipeline stages, in order.</summary>
public enum InspectionStage
{
    Validation,
    Identity,
    Hashing,
    FormatIdentification,
    PeAnalysis,
    SignatureVerification,
    ArchiveInspection,
    YaraScan,
    Rules,
    StabilityCheck,
    Persistence,
}

/// <summary>How a stage ended.</summary>
public enum StageStatus
{
    Completed,

    /// <summary>The stage ran and failed; the result cannot be Clean.</summary>
    Failed,

    /// <summary>The stage does not apply to this file (e.g. PE analysis on a script).</summary>
    NotApplicable,

    /// <summary>The capability is not available (e.g. YARA-X library absent, not on Windows). Recorded, never hidden.</summary>
    Unavailable,

    /// <summary>Stopped by a resource limit; the result is Incomplete.</summary>
    LimitReached,
}

/// <summary>One stage's outcome with timing.</summary>
public sealed record StageResult(InspectionStage Stage, StageStatus Status, double Milliseconds, string? Detail = null);

/// <summary>Whether a finding is something observed in the file, or something concluded from observations.</summary>
public enum FindingKind
{
    Observation,
    Conclusion,
}

/// <summary>
/// One observed fact. <see cref="Group"/> is the independence key: findings that share a group are representations of
/// the same underlying indicator and count once in confidence assessment.
/// </summary>
public sealed record Finding(string Id, string Group, FindingKind Kind, string Source, string Description, bool Weak = false);

/// <summary>File system and content facts, captured through one open handle.</summary>
public sealed record FileFacts(
    string Path,
    long Size,
    string Sha256,
    string Sha512,
    DateTimeOffset? CreatedAt,
    DateTimeOffset? ModifiedAt,
    FileSystemId? FileSystemId);

/// <summary>Volume serial number and file id (NTFS/ReFS 128-bit), stable for the life of the file.</summary>
public sealed record FileSystemId(ulong VolumeSerialNumber, string FileId, uint LinkCount);

/// <summary>Authenticode trust outcome.</summary>
public enum SignatureStatus
{
    Valid,

    /// <summary>A signature is present but does not match the file (tampered) or is malformed.</summary>
    Invalid,

    NotSigned,
    Revoked,

    /// <summary>Chain does not end in a trusted root, or the publisher is explicitly distrusted.</summary>
    Untrusted,

    Expired,

    /// <summary>Verification could not run (not Windows, API unavailable).</summary>
    Unavailable,

    /// <summary>Verification ran but could not reach a conclusion (e.g. revocation status could not be obtained).</summary>
    Incomplete,
}

/// <summary>Where the signature lives.</summary>
public enum SignatureLocation
{
    None,
    Embedded,
    Catalog,
}

/// <summary>Result of Authenticode verification through the Windows trust provider.</summary>
public sealed record SignatureInfo(
    SignatureStatus Status,
    SignatureLocation Location,
    string? Publisher,
    string? Issuer,
    string? Thumbprint,
    DateTimeOffset? TimestampedAt,
    bool RevocationChecked,
    string? TrustProviderCode,
    string Detail);

/// <summary>One YARA-X rule match.</summary>
public sealed record YaraMatch(string Namespace, string Rule, IReadOnlyDictionary<string, string> Metadata);

/// <summary>Summary of a parsed PE image (details are in findings).</summary>
public sealed record PeSummary(
    bool Is64Bit,
    bool IsDll,
    ushort Machine,
    ushort Subsystem,
    DateTimeOffset? LinkerTimestamp,
    int SectionCount,
    int ImportedLibraryCount,
    int ImportedFunctionCount,
    int ExportCount,
    bool HasResources,
    bool HasDebugDirectory,
    string? PdbPath,
    bool HasCertificateTable,
    long OverlaySize,
    IReadOnlyList<PeSectionSummary> Sections);

/// <summary>A PE section as reported in the result.</summary>
public sealed record PeSectionSummary(string Name, uint VirtualSize, uint RawSize, string Permissions, double? Entropy);

#pragma warning restore CS1591

/// <summary>Complete result of one inspection.</summary>
public sealed record InspectionResult(
    Guid ScanId,
    string Path,
    FileFacts? File,
    FileFormat Format,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    string EngineVersion,
    string RuleSetVersion,
    InspectionVerdict Verdict,
    Confidence? Confidence,
    string Reason,
    IReadOnlyList<StageResult> Stages,
    IReadOnlyList<Finding> Findings,
    IReadOnlyList<DetectionResult> Detections,
    SignatureInfo? Signature,
    PeSummary? Pe,
    IReadOnlyList<InspectionResult> Children)
{
    /// <summary>Stages that failed or were cut short.</summary>
    public IEnumerable<StageResult> FailedStages => Stages.Where(s => s.Status is StageStatus.Failed or StageStatus.LimitReached);
}