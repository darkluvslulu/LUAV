using LUAV.Core.Health;
using LUAV.Core.Persistence;
using LUAV.Domain.Health;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace LUAV.Service.Hosting;

/// <summary>
/// Periodically collects health, logs status changes and persists them. To keep idle disk activity near
/// zero, a component is written only when its status changes, plus an hourly heartbeat.
/// </summary>
internal sealed partial class HealthMonitorService(
    HealthAggregator aggregator,
    IHealthHistoryStore history,
    StorageHealth storage,
    HealthSnapshotWriter snapshot,
    IOptions<LuavServiceOptions> options,
    TimeProvider time,
    ILogger<HealthMonitorService> log) : BackgroundService
{
    private static readonly TimeSpan Heartbeat = TimeSpan.FromHours(1);
    private readonly Dictionary<string, (HealthStatus Status, DateTimeOffset WrittenAt)> _last = new(StringComparer.Ordinal);
    private DateTimeOffset _lastPrune = DateTimeOffset.MinValue;

    /// <summary>Most recent report (for IPC in M3).</summary>
    public HealthReport? Latest { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(options.Value.HealthIntervalSeconds), time);
        do
        {
            await TickAsync(stoppingToken).ConfigureAwait(false);
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    internal async Task TickAsync(CancellationToken ct)
    {
        var report = aggregator.Collect();
        Latest = report;
        var toWrite = new List<ComponentHealth>();
        foreach (var c in report.Components)
        {
            var changed = !_last.TryGetValue(c.Component, out var prev) || prev.Status != c.Status;
            if (changed)
            {
                LogStatus(log, c.Component, c.Status, c.Detail ?? "-");
            }

            if (changed || c.ObservedAt - prev.WrittenAt >= Heartbeat)
            {
                toWrite.Add(c);
                _last[c.Component] = (c.Status, c.ObservedAt);
            }
        }

        if (snapshot.Enabled)
        {
            try
            {
                await snapshot.WriteAsync(report, ct).ConfigureAwait(false);
            }
            catch (IOException ex)
            {
                LogSnapshotFailed(log, ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                LogSnapshotFailed(log, ex);
            }
        }

        if (!storage.IsReady)
        {
            return; // Status is still logged; nothing is claimed as persisted.
        }

        try
        {
            if (toWrite.Count > 0)
            {
                await history.AddAsync(toWrite, ct).ConfigureAwait(false);
            }

            if (report.GeneratedAt - _lastPrune > TimeSpan.FromDays(1))
            {
                await history.PruneAsync(report.GeneratedAt.AddDays(-options.Value.HealthRetentionDays), ct).ConfigureAwait(false);
                _lastPrune = report.GeneratedAt;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogPersistFailed(log, ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Health {Component} -> {Status} ({Detail})")]
    private static partial void LogStatus(ILogger logger, string component, HealthStatus status, string detail);

    [LoggerMessage(Level = LogLevel.Error, Message = "Failed to write health snapshot")]
    private static partial void LogSnapshotFailed(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Error, Message = "Failed to persist health history")]
    private static partial void LogPersistFailed(ILogger logger, Exception ex);
}