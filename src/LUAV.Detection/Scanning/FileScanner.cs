using System.Buffers;
using System.Security.Cryptography;

using LUAV.Detection.Rules;
using LUAV.Domain.Detection;
using LUAV.Domain.Files;
using LUAV.Domain.Results;
using LUAV.Domain.Scanning;

namespace LUAV.Detection.Scanning;

/// <summary>
/// On-demand scanner: hashes each file and evaluates content rules. Does not follow reparse points
/// (junctions/symlinks), skips files above the request's size limit, and reports every skipped or
/// failed file so a partial scan is never presented as clean.
/// </summary>
public sealed class FileScanner
{
    /// <summary>Maximum bytes read into memory for content rules. Larger files are hashed but only the prefix is inspected.</summary>
    public const int MaxRuleBytes = 1024 * 1024;

    private const int MaxErrors = 100;
    private readonly IReadOnlyList<IContentRule> _rules;
    private readonly TimeProvider _time;

    /// <summary>Creates the scanner.</summary>
    public FileScanner(IEnumerable<IContentRule> rules, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(time);
        _rules = [.. rules];
        _time = time;
    }

    /// <summary>Scans the request's path.</summary>
    public async Task<ScanResult> ScanAsync(ScanRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var started = _time.GetUtcNow();
        var detections = new List<DetectionResult>();
        var errors = new List<Error>();
        int scanned = 0, skipped = 0, failed = 0;

        IEnumerable<string> files;
        if (File.Exists(request.Path))
        {
            files = [request.Path];
        }
        else if (Directory.Exists(request.Path))
        {
            files = Directory.EnumerateFiles(request.Path, "*", new EnumerationOptions
            {
                RecurseSubdirectories = request.Recursive,
                AttributesToSkip = FileAttributes.ReparsePoint,
                IgnoreInaccessible = true,
                ReturnSpecialDirectories = false,
            });
        }
        else
        {
            return new ScanResult(request.Id, ScanOutcome.Failed, started, _time.GetUtcNow(), 0, 0, 0, [], [new Error("scan.path.not_found", "Path does not exist.")]);
        }

        try
        {
            foreach (var path in files)
            {
                ct.ThrowIfCancellationRequested();
                var outcome = await ScanFileAsync(path, request.MaxFileSize, detections, ct).ConfigureAwait(false);
                switch (outcome)
                {
                    case { IsSuccess: true, Value: true }:
                        scanned++;
                        break;
                    case { IsSuccess: true, Value: false }:
                        skipped++;
                        break;
                    default:
                        failed++;
                        if (errors.Count < MaxErrors)
                        {
                            errors.Add(outcome.Error!);
                        }

                        break;
                }
            }
        }
        catch (OperationCanceledException)
        {
            return new ScanResult(request.Id, ScanOutcome.Cancelled, started, _time.GetUtcNow(), scanned, skipped, failed, detections, errors);
        }

        var result = failed > 0 || skipped > 0 ? ScanOutcome.CompletedWithErrors : ScanOutcome.Completed;
        return new ScanResult(request.Id, result, started, _time.GetUtcNow(), scanned, skipped, failed, detections, errors);
    }

    /// <summary>Returns true if scanned, false if skipped by policy, or an error.</summary>
    private async Task<Result<bool>> ScanFileAsync(string path, long maxSize, List<DetectionResult> detections, CancellationToken ct)
    {
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.Open, Access = FileAccess.Read, Share = FileShare.ReadWrite | FileShare.Delete, Options = FileOptions.SequentialScan };
            await using var stream = new FileStream(path, options);
            if (stream.Length > maxSize)
            {
                return false;
            }

            var prefixLength = (int)Math.Min(stream.Length, MaxRuleBytes);
            var buffer = ArrayPool<byte>.Shared.Rent(Math.Max(prefixLength, 1));
            try
            {
                await stream.ReadExactlyAsync(buffer.AsMemory(0, prefixLength), ct).ConfigureAwait(false);
                using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                sha.AppendData(buffer, 0, prefixLength);
                var chunk = ArrayPool<byte>.Shared.Rent(81920);
                try
                {
                    int read;
                    while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
                    {
                        sha.AppendData(chunk, 0, read);
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(chunk);
                }

                var identity = FileIdentity.Create(path, stream.Length, Convert.ToHexStringLower(sha.GetHashAndReset()));
                if (!identity.IsSuccess)
                {
                    return identity.Error!;
                }

                foreach (var rule in _rules)
                {
                    if (rule.Evaluate(identity.Value, buffer.AsSpan(0, prefixLength)) is { } d)
                    {
                        detections.Add(d);
                    }
                }

                return true;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new Error("scan.file.unreadable", $"{Path.GetFileName(path)}: {ex.GetType().Name}");
        }
    }
}