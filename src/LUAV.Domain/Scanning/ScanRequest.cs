using LUAV.Domain.Results;

namespace LUAV.Domain.Scanning;

/// <summary>A validated request to scan a file or directory.</summary>
public sealed record ScanRequest
{
    /// <summary>Default per-file size limit (64 MiB).</summary>
    public const long DefaultMaxFileSize = 64L * 1024 * 1024;

    private ScanRequest(Guid id, string path, bool recursive, long maxFileSize)
    {
        Id = id;
        Path = path;
        Recursive = recursive;
        MaxFileSize = maxFileSize;
    }

    /// <summary>Request id.</summary>
    public Guid Id { get; }

    /// <summary>Fully qualified, normalised path.</summary>
    public string Path { get; }

    /// <summary>Whether to descend into subdirectories.</summary>
    public bool Recursive { get; }

    /// <summary>Files larger than this are skipped and reported as skipped, not as clean.</summary>
    public long MaxFileSize { get; }

    /// <summary>Creates a validated request. Relative paths, device paths and paths with invalid characters are rejected.</summary>
    public static Result<ScanRequest> Create(string path, bool recursive = true, long maxFileSize = DefaultMaxFileSize, Guid? id = null)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 32_767)
        {
            return Error.Validation("scan.path.invalid", "Path is required and at most 32,767 characters.");
        }

        if (path.AsSpan().IndexOfAny(System.IO.Path.GetInvalidPathChars()) >= 0)
        {
            return Error.Validation("scan.path.invalid_chars", "Path contains invalid characters.");
        }

        if (!System.IO.Path.IsPathFullyQualified(path))
        {
            return Error.Validation("scan.path.not_rooted", "Path must be fully qualified.");
        }

        if (path.StartsWith(@"\\.\", StringComparison.Ordinal) || path.StartsWith(@"\\?\GLOBALROOT", StringComparison.OrdinalIgnoreCase))
        {
            return Error.Validation("scan.path.device", "Device paths are not accepted.");
        }

        if (maxFileSize is < 1 or > 4L * 1024 * 1024 * 1024)
        {
            return Error.Validation("scan.max_size.range", "Max file size must be between 1 byte and 4 GiB.");
        }

        return new ScanRequest(id ?? Guid.CreateVersion7(), System.IO.Path.GetFullPath(path), recursive, maxFileSize);
    }
}