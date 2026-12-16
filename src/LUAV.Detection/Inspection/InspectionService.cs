using System.Diagnostics;

using LUAV.Core.Persistence;
using LUAV.Domain.Inspection;

namespace LUAV.Detection.Inspection;

/// <summary>
/// Application service over <see cref="FileInspector"/>: bounds concurrent inspections process-wide, persists every
/// result (persistence outcome recorded as its own stage, never altering the verdict), and is what hosts (service,
/// probe, Foundry) call. Persistence failure is reported in the result, not swallowed.
/// </summary>
public sealed class InspectionService(FileInspector inspector, IInspectionStore? store = null, int maxConcurrency = 2) : IDisposable
{
    private readonly SemaphoreSlim _gate = new(Math.Clamp(maxConcurrency, 1, 64));

    /// <summary>The engine.</summary>
    public FileInspector Inspector => inspector;

    /// <summary>Inspects one file and persists the result when a store is configured.</summary>
    public async Task<InspectionResult> InspectAsync(string path, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        InspectionResult result;
        try
        {
            result = await inspector.InspectFileAsync(path, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }

        if (store is null)
        {
            return result with { Stages = [.. result.Stages, new StageResult(InspectionStage.Persistence, StageStatus.NotApplicable, 0, "No store configured.")] };
        }

        var sw = Stopwatch.StartNew();
        var saved = await store.AddAsync(result, ct).ConfigureAwait(false);
        return result with
        {
            Stages = [.. result.Stages, new StageResult(InspectionStage.Persistence, saved.IsSuccess ? StageStatus.Completed : StageStatus.Failed, Math.Round(sw.Elapsed.TotalMilliseconds, 3), saved.Error?.Message)],
        };
    }

    /// <inheritdoc/>
    public void Dispose() => _gate.Dispose();
}