using LUAV.Core.Persistence;
using LUAV.Intelligence;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LUAV.Service.Hosting;

/// <summary>
/// Runs the M6 intelligence engine for the service lifetime and applies bounded retention: closed alerts and
/// unreferenced intelligence records older than <see cref="Retention"/> are pruned once a day. Open alerts and
/// the evidence they reference are kept regardless of age.
/// </summary>
internal sealed partial class IntelligenceHostService(
    IntelligenceEngine engine,
    IIntelligenceStore store,
    TimeProvider time,
    ILogger<IntelligenceHostService> log) : BackgroundService
{
    /// <summary>How long closed alerts and unreferenced records are kept.</summary>
    public static readonly TimeSpan Retention = TimeSpan.FromDays(30);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var run = engine.RunAsync(stoppingToken);
        var prune = PruneLoopAsync(stoppingToken);
        await Task.WhenAll(run, prune).ConfigureAwait(false);
    }

    private async Task PruneLoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromDays(1), time);
        do
        {
            try
            {
                await store.PruneAsync(time.GetUtcNow() - Retention, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
#pragma warning disable CA1031 // Retention failure must not stop intelligence; it is logged and retried tomorrow.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogPruneFailed(log, ex);
            }
        }
        while (await WaitAsync(timer, ct).ConfigureAwait(false));
    }

    private static async Task<bool> WaitAsync(PeriodicTimer timer, CancellationToken ct)
    {
        try
        {
            return await timer.WaitForNextTickAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>Routes engine diagnostics to the service log.</summary>
    public static void Log(ILogger log, IntelligenceDiagnostic d)
    {
        ArgumentNullException.ThrowIfNull(d);
        if (d.Error)
        {
            LogDiagnosticError(log, d.Code, d.Message);
        }
        else
        {
            LogDiagnostic(log, d.Code, d.Message);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Intelligence: {Code} {Message}")]
    private static partial void LogDiagnostic(ILogger log, string code, string message);

    [LoggerMessage(Level = LogLevel.Error, Message = "Intelligence: {Code} {Message}")]
    private static partial void LogDiagnosticError(ILogger log, string code, string message);

    [LoggerMessage(Level = LogLevel.Error, Message = "Intelligence retention prune failed")]
    private static partial void LogPruneFailed(ILogger log, Exception ex);
}