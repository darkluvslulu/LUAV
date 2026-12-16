using Microsoft.Win32.SafeHandles;

namespace LUAV.Domain.Inspection;

/// <summary>
/// Authenticode verification. Implemented in LUAV.Windows with WinVerifyTrust (embedded and catalog signatures);
/// the engine works without it and records the stage as Unavailable.
/// </summary>
public interface ISignatureVerifier
{
    /// <summary>Verifies the file open on <paramref name="handle"/> (the same handle the engine hashed).</summary>
    SignatureInfo Verify(SafeFileHandle handle, string path, CancellationToken ct);
}

/// <summary>File-system identity of an open handle, and reparse-point detection.</summary>
public interface IFileSystemInspector
{
    /// <summary>Returns the volume serial and file id of the open file, or null when the file system does not supply them.</summary>
    FileSystemId? GetId(SafeFileHandle handle);
}