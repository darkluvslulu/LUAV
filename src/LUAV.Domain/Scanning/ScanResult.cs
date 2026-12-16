using LUAV.Domain.Detection;
using LUAV.Domain.Results;

namespace LUAV.Domain.Scanning;

/// <summary>How a scan ended.</summary>
public enum ScanOutcome
{
    /// <summary>Every eligible file was scanned.</summary>
    Completed,

    /// <summary>Finished, but some files could not be scanned (see errors/skipped). Not "clean".</summary>
    CompletedWithErrors,

    /// <summary>Cancelled before completion; results are partial.</summary>
    Cancelled,

    /// <summary>The scan could not run.</summary>
    Failed,
}

/// <summary>Result of a scan. Skipped and failed files are counted explicitly so "nothing found" is never confused with "not scanned".</summary>
/// <param name="RequestId">The request.</param>
/// <param name="Outcome">How it ended.</param>
/// <param name="StartedAt">Start (UTC).</param>
/// <param name="CompletedAt">End (UTC).</param>
/// <param name="FilesScanned">Files fully scanned.</param>
/// <param name="FilesSkipped">Files not scanned by policy (e.g. size limit).</param>
/// <param name="FilesFailed">Files that could not be read.</param>
/// <param name="Detections">Detections found.</param>
/// <param name="Errors">Errors (bounded sample).</param>
public sealed record ScanResult(
    Guid RequestId,
    ScanOutcome Outcome,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    int FilesScanned,
    int FilesSkipped,
    int FilesFailed,
    IReadOnlyList<DetectionResult> Detections,
    IReadOnlyList<Error> Errors)
{
    /// <summary>Per-file inspection results (empty for results produced before M5 or when the path did not exist).</summary>
    public IReadOnlyList<LUAV.Domain.Inspection.InspectionResult> Inspections { get; init; } = [];
}