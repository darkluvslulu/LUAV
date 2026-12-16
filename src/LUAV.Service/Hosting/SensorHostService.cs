using LUAV.Core.Lineage;
using LUAV.Core.Sensors;
using LUAV.Sensor.Contracts;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LUAV.Service.Hosting;

/// <summary>
/// Runs every registered sensor whose capability is Available and feeds its events into the lineage
/// tracker. Unavailable sensors are logged with their reason and left Unavailable. Events also go to the
/// M6 intelligence engine without blocking the sensor.
/// </summary>
internal sealed partial class SensorHostService(
    SensorRegistry registry,
    ProcessLineageTracker lineage,
    LUAV.Intelligence.IntelligenceEngine intelligence,
    ILogger<SensorHostService> log) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var runs = new List<Task>();
        foreach (var source in registry.Sources)
        {
            var capability = source.EvaluateCapability();
            if (capability.Availability != CapabilityAvailability.Available)
            {
                LogUnavailable(log, source.SourceId, capability.Reason ?? capability.Requirement);
            }

            // Run regardless: an unavailable source records its own Unavailable health and returns immediately.
            runs.Add(RunAsync(source, stoppingToken));
        }

        return Task.WhenAll(runs);
    }

    private async Task RunAsync(IEventSource source, CancellationToken ct)
    {
        LogStarting(log, source.SourceId);
        try
        {
            await foreach (var e in source.ReadEventsAsync(ct).ConfigureAwait(false))
            {
                lineage.Apply(e);
                intelligence.Offer(e); // never blocks: a full intelligence queue counts a drop and reports Degraded
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
#pragma warning disable CA1031 // A failing sensor must not take down the service; its health shows Faulted.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogFailed(log, ex, source.SourceId);
        }

        var finalState = source.GetHealth().State;
        LogStopped(log, source.SourceId, finalState);
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Sensor {SourceId} unavailable: {Reason}")]
    private static partial void LogUnavailable(ILogger logger, string sourceId, string reason);

    [LoggerMessage(Level = LogLevel.Information, Message = "Starting sensor {SourceId}")]
    private static partial void LogStarting(ILogger logger, string sourceId);

    [LoggerMessage(Level = LogLevel.Error, Message = "Sensor {SourceId} failed")]
    private static partial void LogFailed(ILogger logger, Exception ex, string sourceId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Sensor {SourceId} stopped in state {State}")]
    private static partial void LogStopped(ILogger logger, string sourceId, SensorHealthState state);
}