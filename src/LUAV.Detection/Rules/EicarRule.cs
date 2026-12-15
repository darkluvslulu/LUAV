using System.Text;

using LUAV.Domain.Detection;
using LUAV.Domain.Files;

namespace LUAV.Detection.Rules;

/// <summary>
/// Detects the EICAR anti-malware test file: the 68-byte EICAR string at the start of the file, optionally
/// followed by whitespace, with a total size of at most 128 bytes (per the EICAR specification).
/// EICAR is harmless; detecting it proves the scan path works end to end.
/// </summary>
public sealed class EicarRule : IContentRule
{
    // Split so this source file itself does not contain the full test string.
    private static readonly byte[] Signature = Encoding.ASCII.GetBytes(
        @"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

    /// <inheritdoc />
    public string RuleId => "static.eicar-test-file";

    /// <inheritdoc />
    public int Version => 1;

    /// <inheritdoc />
    public DetectionResult? Evaluate(FileIdentity file, ReadOnlySpan<byte> content)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (content.Length > 128 || !content.StartsWith(Signature))
        {
            return null;
        }

        foreach (var b in content[Signature.Length..])
        {
            if (b is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n' or 0x1A))
            {
                return null;
            }
        }

        var evidence = EvidenceReference.Create(EvidenceKind.FileContent, file.Sha256, "EICAR string at offset 0").Value;
        return DetectionResult.Create(
            RuleId,
            Version,
            Severity.Informational,
            Confidence.Create(1.0).Value,
            "File is the EICAR anti-malware test file (harmless test content).",
            [evidence]).Value;
    }
}