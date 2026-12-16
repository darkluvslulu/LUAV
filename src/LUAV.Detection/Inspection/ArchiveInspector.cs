using System.IO.Compression;

using LUAV.Detection.Rules;
using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;

namespace LUAV.Detection.Inspection;

/// <summary>Result of inspecting an archive's members.</summary>
public sealed record ArchiveOutcome(StageStatus Status, string Detail, IReadOnlyList<InspectionResult> Children, IReadOnlyList<Finding> Findings, IReadOnlyList<RuleOutcome> Outcomes);

/// <summary>
/// Inspects ZIP (including Office Open XML) and GZIP members in memory, one at a time, never writing them to disk and
/// never executing them. Enforced limits: member count, per-member size, total decompressed bytes (shared across all
/// nesting levels), compression ratio, nesting depth (by the caller) and wall-clock time. Hitting any limit makes the
/// stage LimitReached, so the file cannot be reported clean.
/// </summary>
public sealed class ArchiveInspector(FileInspectorOptions options, ArchiveBudget budget, Func<string, ReadOnlyMemory<byte>, CancellationToken, InspectionResult> inspectMember)
{
    /// <summary>Inspects the archive.</summary>
    public ArchiveOutcome Inspect(ByteSource src, FileFormat format, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(src);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        // A non-positive limit cancels at once (CancelAfter(0) would only cancel asynchronously).
        if (options.ArchiveTimeout <= TimeSpan.Zero)
        {
            timeout.Cancel();
        }
        else
        {
            timeout.CancelAfter(options.ArchiveTimeout);
        }
        var children = new List<InspectionResult>();
        var findings = new List<Finding>();
        var limits = new List<string>();
        try
        {
            if (format == FileFormat.Gzip)
            {
                timeout.Token.ThrowIfCancellationRequested();
                using var gz = new GZipStream(new ByteSourceStream(src), CompressionMode.Decompress);
                var data = ReadBounded(gz, Math.Min(options.MaxArchiveEntryBytes, budget.Remaining), timeout.Token, out var truncated);
                if (truncated)
                {
                    limits.Add($"decompressed content exceeds {Math.Min(options.MaxArchiveEntryBytes, budget.Remaining)} bytes");
                }
                else
                {
                    if (!budget.TryTake(data.Length))
                    {
                        limits.Add($"total decompressed size limit ({options.MaxArchiveTotalBytes} bytes) reached");
                    }
                    else
                    {
                        CheckRatio("gzip member", data.Length, src.Length, findings, limits);
                        children.Add(inspectMember("gzip-member", data, timeout.Token));
                    }
                }
            }
            else
            {
                // .NET reads the whole central directory into memory when the archive is opened, so check what
                // the end record declares first.
                if (CentralDirectoryProblem(src, options) is { } directory)
                {
                    return Done(StageStatus.LimitReached, directory, children, findings);
                }

                using var zip = new ZipArchive(new ByteSourceStream(src), ZipArchiveMode.Read, leaveOpen: false);
                var count = 0;
                foreach (var entry in zip.Entries)
                {
                    timeout.Token.ThrowIfCancellationRequested();
                    if (entry.FullName.EndsWith('/') && entry.Length == 0)
                    {
                        continue; // directory
                    }

                    if (++count > options.MaxArchiveEntries)
                    {
                        limits.Add($"more than {options.MaxArchiveEntries} members");
                        break;
                    }

                    if (entry.FullName.Contains("../", StringComparison.Ordinal) || entry.FullName.Contains(@"..\", StringComparison.Ordinal) || Path.IsPathRooted(entry.FullName))
                    {
                        findings.Add(new Finding("archive.path-traversal", "archive.path-traversal", FindingKind.Observation, "archive",
                            $"Member name '{Clip(entry.FullName)}' would write outside the extraction folder if extracted."));
                    }

                    if (entry.IsEncrypted)
                    {
                        limits.Add($"member '{Clip(entry.FullName)}' is encrypted and was not inspected");
                        continue;
                    }

                    if (!CheckRatio(entry.FullName, entry.Length, entry.CompressedLength, findings, limits))
                    {
                        continue;
                    }

                    if (entry.Length > options.MaxArchiveEntryBytes)
                    {
                        limits.Add($"member '{Clip(entry.FullName)}' is {entry.Length} bytes (limit {options.MaxArchiveEntryBytes})");
                        continue;
                    }

                    if (!budget.TryTake(entry.Length))
                    {
                        limits.Add($"total decompressed size limit ({options.MaxArchiveTotalBytes} bytes) reached");
                        break;
                    }

                    using var stream = entry.Open();
                    var data = ReadBounded(stream, entry.Length, timeout.Token, out var truncated);
                    if (truncated)
                    {
                        // The member decompresses to more than its header declared: a classic bomb technique.
                        findings.Add(new Finding("archive.size-mismatch", "archive.bomb", FindingKind.Observation, "archive",
                            $"Member '{Clip(entry.FullName)}' decompresses to more than its declared {entry.Length} bytes."));
                        limits.Add($"member '{Clip(entry.FullName)}' exceeded its declared size");
                        continue;
                    }

                    children.Add(inspectMember(entry.FullName, data, timeout.Token));
                }
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            limits.Add($"archive inspection exceeded {options.ArchiveTimeout.TotalSeconds:0} s");
        }
        catch (InvalidDataException ex)
        {
            return Done(StageStatus.Failed, $"Archive is corrupt or uses an unsupported method: {ex.Message}", children, findings);
        }
        catch (Exception ex) when (ex is NotSupportedException or IOException)
        {
            // Unsupported compression methods and reads past a truncated source.
            return Done(StageStatus.Failed, $"Archive could not be read: {ex.Message}", children, findings);
        }

        return Done(limits.Count > 0 ? StageStatus.LimitReached : StageStatus.Completed,
            limits.Count > 0 ? string.Join("; ", limits.Take(5)) : $"{children.Count} member(s) inspected",
            children, findings);
    }

    /// <summary>Most central-directory bytes an archive may declare before it is opened.</summary>
    public const long MaxCentralDirectoryBytes = 16L * 1024 * 1024;

    /// <summary>Why the central directory declared by the ZIP end record is too large to open, or null.</summary>
    internal static string? CentralDirectoryProblem(ByteSource src, FileInspectorOptions options)
    {
        // The end record is in the last 22 + 65,535 bytes (record plus maximum comment).
        var tailLength = (int)Math.Min(src.Length, 22 + 65_535);
        var tail = new byte[tailLength];
        if (!src.TryReadExact(src.Length - tailLength, tail))
        {
            return null; // Let the ZIP reader report the damage.
        }

        for (var i = tailLength - 22; i >= 0; i--)
        {
            if (System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(i)) != 0x0605_4B50)
            {
                continue;
            }

            long entries = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(i + 10));
            long size = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(i + 12));
            if ((entries == 0xFFFF || size == 0xFFFF_FFFF) && i >= 20
                && System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(i - 20)) == 0x0706_4B50)
            {
                // ZIP64: the locator points at the ZIP64 end record, which holds 64-bit counts.
                var record = new byte[56];
                var at = (long)System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(tail.AsSpan(i - 12));
                if (at >= 0 && at <= src.Length - 56 && src.TryReadExact(at, record)
                    && System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(record) == 0x0606_4B50)
                {
                    entries = (long)Math.Min(System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(record.AsSpan(32)), long.MaxValue);
                    size = (long)Math.Min(System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(record.AsSpan(40)), long.MaxValue);
                }
            }

            if (size > MaxCentralDirectoryBytes)
            {
                return $"central directory declares {size} bytes (limit {MaxCentralDirectoryBytes}); not opened";
            }

            // Members beyond the limit are not inspected anyway; refuse directories far past it before loading them.
            var ceiling = Math.Max(1024L, (long)options.MaxArchiveEntries * 4);
            return entries > ceiling ? $"central directory declares {entries} entries (limit {options.MaxArchiveEntries}); not opened" : null;
        }

        return null;
    }

    private static ArchiveOutcome Done(StageStatus status, string detail, List<InspectionResult> children, List<Finding> findings)
    {
        var outcomes = new List<RuleOutcome>();
        foreach (var c in children)
        {
            if (c.Verdict is InspectionVerdict.Malicious or InspectionVerdict.Suspicious)
            {
                var top = c.Detections.OrderByDescending(d => d.Confidence.Value).FirstOrDefault();
                outcomes.Add(new RuleOutcome(
                    DetectionResult.Create(
                        "archive.member-detection", 1, top?.Severity ?? Severity.Medium, c.Confidence ?? Confidence.Create(0.5).Value,
                        Truncate($"Archive member '{Clip(c.Path)}' is {c.Verdict}: {c.Reason}", 1000),
                        [EvidenceReference.Create(EvidenceKind.ArchiveMember, c.ScanId.ToString(), $"member {Clip(c.Path)} sha256 {c.File?.Sha256}").Value],
                        top?.Category ?? "archive").Value,
                    Definitive: c.Verdict == InspectionVerdict.Malicious));
            }
        }

        // A member that could not be fully inspected leaves the archive incompletely inspected.
        var incompleteChild = children.FirstOrDefault(c => c.Verdict is InspectionVerdict.Failed or InspectionVerdict.Incomplete);
        if (incompleteChild is not null && status == StageStatus.Completed)
        {
            status = StageStatus.LimitReached;
            detail = $"member '{Clip(incompleteChild.Path)}' was not fully inspected: {incompleteChild.Reason}";
        }

        return new ArchiveOutcome(status, detail, children, findings, outcomes);
    }

    private bool CheckRatio(string name, long uncompressed, long compressed, List<Finding> findings, List<string> limits)
    {
        var ratio = (double)uncompressed / Math.Max(1, compressed);
        if (ratio <= options.MaxCompressionRatio || uncompressed < 1024 * 1024)
        {
            return true;
        }

        findings.Add(new Finding("archive.compression-ratio", "archive.bomb", FindingKind.Observation, "archive",
            $"Member '{Clip(name)}' expands {ratio:0}x ({compressed} → {uncompressed} bytes); limit {options.MaxCompressionRatio:0}x."));
        limits.Add($"member '{Clip(name)}' exceeds the compression-ratio limit");
        return false;
    }

    private static byte[] ReadBounded(Stream s, long max, CancellationToken ct, out bool truncated)
    {
        var buffer = new MemoryStream();
        var chunk = new byte[81920];
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var n = s.Read(chunk, 0, chunk.Length);
            if (n <= 0)
            {
                truncated = false;
                return buffer.ToArray();
            }

            if (buffer.Length + n > max)
            {
                truncated = true;
                return [];
            }

            buffer.Write(chunk, 0, n);
        }
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];

    private static string Clip(string s) => s.Length <= 200 ? s : s[..200] + "…";
}