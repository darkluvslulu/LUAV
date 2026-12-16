using LUAV.Detection.Inspection;
using LUAV.Domain.Inspection;
using LUAV.Domain.Results;
using LUAV.Domain.Scanning;

namespace LUAV.Detection.Scanning;

/// <summary>
/// Scans a file or directory by inspecting each file with the static inspection engine (bounded concurrency through
/// <see cref="InspectionService"/>). Reparse points are not followed during enumeration. The outcome is Completed only
/// when every file was inspected to a definite verdict; any Failed, Incomplete or Unsupported file makes it
/// CompletedWithErrors, so a partial scan is never reported as clean.
/// </summary>
public sealed class FileScanner(InspectionService inspection, TimeProvider time)
{
    private const int MaxErrors = 100;

    /// <summary>Scans the request's path.</summary>
    public async Task<ScanResult> ScanAsync(ScanRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var started = time.GetUtcNow();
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
            return new ScanResult(request.Id, ScanOutcome.Failed, started, time.GetUtcNow(), 0, 0, 0, [], [new Error("scan.path.not_found", "Path does not exist.")]);
        }

        var inspections = new List<InspectionResult>();
        var errors = new List<Error>();
        int scanned = 0, skipped = 0, failed = 0;
        var gate = new Lock();
        try
        {
            await Parallel.ForEachAsync(files, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct }, async (path, token) =>
            {
                long size;
                try
                {
                    size = new FileInfo(path).Length;
                }
                catch (IOException)
                {
                    size = 0;
                }

                if (size > request.MaxFileSize)
                {
                    lock (gate)
                    {
                        skipped++;
                        AddError(errors, new Error("scan.file.too_large", $"{Path.GetFileName(path)}: {size} bytes exceeds the scan limit of {request.MaxFileSize}."));
                    }

                    return;
                }

                var r = await inspection.InspectAsync(path, token).ConfigureAwait(false);
                lock (gate)
                {
                    inspections.Add(r);
                    switch (r.Verdict)
                    {
                        case InspectionVerdict.Failed:
                            failed++;
                            AddError(errors, new Error("scan.file.failed", $"{Path.GetFileName(path)}: {r.Reason}"));
                            break;
                        case InspectionVerdict.Incomplete or InspectionVerdict.Unsupported:
                            scanned++;
                            AddError(errors, new Error($"scan.file.{r.Verdict.ToString().ToLowerInvariant()}", $"{Path.GetFileName(path)}: {r.Reason}"));
                            break;
                        default:
                            scanned++;
                            break;
                    }
                }
            }).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Build(request, ScanOutcome.Cancelled, started, scanned, skipped, failed, inspections, errors);
        }

        var incomplete = failed > 0 || skipped > 0 || inspections.Any(i => i.Verdict is InspectionVerdict.Incomplete or InspectionVerdict.Unsupported);
        return Build(request, incomplete ? ScanOutcome.CompletedWithErrors : ScanOutcome.Completed, started, scanned, skipped, failed, inspections, errors);
    }

    private ScanResult Build(ScanRequest request, ScanOutcome outcome, DateTimeOffset started, int scanned, int skipped, int failed, List<InspectionResult> inspections, List<Error> errors) =>
        new(request.Id, outcome, started, time.GetUtcNow(), scanned, skipped, failed, [.. inspections.SelectMany(i => i.Detections)], errors) { Inspections = inspections };

    private static void AddError(List<Error> errors, Error e)
    {
        if (errors.Count < MaxErrors)
        {
            errors.Add(e);
        }
    }
}