using LUAV.Domain.Results;

namespace LUAV.Domain.Files;

/// <summary>Identifies file content at a point in time: where it was, how big, and its SHA-256.</summary>
public sealed record FileIdentity
{
    private FileIdentity(string path, long size, string sha256)
    {
        Path = path;
        Size = size;
        Sha256 = sha256;
    }

    /// <summary>Full path where the content was observed.</summary>
    public string Path { get; }

    /// <summary>Size in bytes.</summary>
    public long Size { get; }

    /// <summary>Lower-case hex SHA-256 of the content.</summary>
    public string Sha256 { get; }

    /// <summary>Creates a validated identity.</summary>
    public static Result<FileIdentity> Create(string path, long size, string sha256)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return Error.Validation("file.path.empty", "File path is required.");
        }

        if (size < 0)
        {
            return Error.Validation("file.size.negative", "File size cannot be negative.");
        }

        if (sha256 is null || sha256.Length != 64 || !sha256.All(char.IsAsciiHexDigitLower))
        {
            return Error.Validation("file.sha256.invalid", "SHA-256 must be 64 lower-case hex characters.");
        }

        return new FileIdentity(path, size, sha256);
    }
}