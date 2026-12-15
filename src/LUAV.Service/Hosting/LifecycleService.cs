using LUAV.Core.Persistence;
using LUAV.Storage.Sqlite;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LUAV.Service.Hosting;

/// <summary>
/// Runs first: initialises storage (migrations, integrity) and audits start/stop. If storage cannot be
/// initialised the service keeps running sensors but reports storage Faulted; it does not pretend to persist.
/// </summary>
internal sealed partial class LifecycleService(
    LuavDatabase database,
    StorageHealth storageHealth,
    IAuditLog audit,
    TimeProvider time,
    ILogger<LifecycleService> log) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var init = await database.InitializeAsync(cancellationToken).ConfigureAwait(false);
        storageHealth.Set(init);
        if (!init.IsSuccess)
        {
            LogStorageFailed(log, init.Error!.Code, init.Error.Message);
            return;
        }

        LogStorageReady(log, database.FilePath, LuavDatabase.CurrentSchemaVersion);
        await audit.AppendAsync(new AuditEntry(time.GetUtcNow(), "service", "service.start", null, AuditOutcome.Succeeded, null), cancellationToken).ConfigureAwait(false);

        var chain = await audit.VerifyAsync(cancellationToken).ConfigureAwait(false);
        if (!chain.IsSuccess)
        {
            LogAuditChainBroken(log, chain.Error!.Message);
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (storageHealth.IsReady)
        {
            await audit.AppendAsync(new AuditEntry(time.GetUtcNow(), "service", "service.stop", null, AuditOutcome.Succeeded, null), cancellationToken).ConfigureAwait(false);
        }
    }

    [LoggerMessage(Level = LogLevel.Critical, Message = "Storage initialisation failed ({Code}): {Message}")]
    private static partial void LogStorageFailed(ILogger logger, string code, string message);

    [LoggerMessage(Level = LogLevel.Information, Message = "Storage ready at {Path} (schema v{Version})")]
    private static partial void LogStorageReady(ILogger logger, string path, int version);

    [LoggerMessage(Level = LogLevel.Critical, Message = "Audit log chain verification failed: {Message}")]
    private static partial void LogAuditChainBroken(ILogger logger, string message);
}