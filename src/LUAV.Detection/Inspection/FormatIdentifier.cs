using System.Text;

using LUAV.Domain.Inspection;

namespace LUAV.Detection.Inspection;

/// <summary>
/// Identifies a file's format from its content. The extension is consulted only to name a script type once the
/// content is known to be text (scripts have no magic bytes); it never overrides binary magic, so an executable
/// renamed to .txt is still identified as a PE.
/// </summary>
public static class FormatIdentifier
{
    /// <summary>Bytes of prefix the identifier needs.</summary>
    public const int PrefixLength = 4096;

    private static readonly byte[] SevenZipMagic = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
    private static readonly byte[] OleMagic = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    private static readonly byte[] Utf16Le = [0xFF, 0xFE];
    private static readonly byte[] Utf16Be = [0xFE, 0xFF];

    /// <summary>Identifies the format.</summary>
    public static FileFormat Identify(ReadOnlySpan<byte> prefix, long length, string? fileName)
    {
        if (length == 0)
        {
            return FileFormat.Empty;
        }

        if (prefix.StartsWith("MZ"u8))
        {
            return FileFormat.PortableExecutable;
        }

        if (prefix.StartsWith("PK\x03\x04"u8) || prefix.StartsWith("PK\x05\x06"u8))
        {
            return prefix.IndexOf("[Content_Types].xml"u8) >= 0 ? FileFormat.OfficeOpenXml : FileFormat.Zip;
        }

        if (prefix.Length >= 2 && prefix[0] == 0x1F && prefix[1] == 0x8B)
        {
            return FileFormat.Gzip;
        }

        if (prefix.StartsWith(SevenZipMagic))
        {
            return FileFormat.SevenZip;
        }

        if (prefix.StartsWith("Rar!\x1A\x07"u8))
        {
            return FileFormat.Rar;
        }

        if (prefix.StartsWith("MSCF"u8))
        {
            return FileFormat.Cab;
        }

        if (prefix.StartsWith("%PDF-"u8))
        {
            return FileFormat.Pdf;
        }

        if (prefix.StartsWith(OleMagic))
        {
            return FileFormat.OleCompoundDocument;
        }

        if (prefix.StartsWith(@"{\rtf"u8))
        {
            return FileFormat.Rtf;
        }

        if (!IsText(prefix))
        {
            return FileFormat.Unknown;
        }

        return Path.GetExtension(fileName ?? string.Empty).ToUpperInvariant() switch
        {
            ".PS1" or ".PSM1" or ".PSD1" => FileFormat.PowerShellScript,
            ".BAT" or ".CMD" => FileFormat.BatchScript,
            ".JS" or ".JSE" or ".MJS" => FileFormat.JavaScript,
            ".VBS" or ".VBE" => FileFormat.VBScript,
            _ => FileFormat.Text,
        };
    }

    /// <summary>True for formats that have structural analysis beyond hashing and pattern rules.</summary>
    public static bool HasStructuralAnalysis(FileFormat f) => f is FileFormat.PortableExecutable or FileFormat.Zip or FileFormat.OfficeOpenXml or FileFormat.Gzip or FileFormat.Empty;

    /// <summary>True for containers the engine opens and inspects member by member.</summary>
    public static bool IsInspectableArchive(FileFormat f) => f is FileFormat.Zip or FileFormat.OfficeOpenXml or FileFormat.Gzip;

    private static bool IsText(ReadOnlySpan<byte> prefix)
    {
        // UTF-16 BOM: treat as text (PowerShell commonly saves UTF-16).
        if (prefix.StartsWith(Utf16Le) || prefix.StartsWith(Utf16Be))
        {
            return true;
        }

        var control = 0;
        foreach (var b in prefix)
        {
            if (b == 0)
            {
                return false;
            }

            if (b < 0x09 || (b > 0x0D && b < 0x20 && b != 0x1A && b != 0x1B))
            {
                control++;
            }
        }

        return prefix.Length == 0 || control * 100 / prefix.Length < 2 || Utf8Valid(prefix);
    }

    private static bool Utf8Valid(ReadOnlySpan<byte> s)
    {
        try
        {
            _ = new UTF8Encoding(false, true).GetCharCount(s);
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }
}