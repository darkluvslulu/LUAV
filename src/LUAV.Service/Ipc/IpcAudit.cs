using LUAV.Core.Persistence;

namespace LUAV.Service.Ipc;

/// <summary>Where the pipe server records security-relevant events.</summary>
internal interface IIpcAuditSink
{
    Task RecordAsync(AuditEntry entry, CancellationToken ct);
}

/// <summary>
/// Writes IPC audit entries to the hash-chained audit log, at most <c>limit</c> per minute so a hostile local
/// process cannot flood the log; suppressed entries are counted and summarised in the next written entry.
/// Nothing is written while storage is not ready (the event is still logged by the caller).
/// </summary>
internal sealed class ThrottledAuditSink(IAuditLog log, Func<bool> storageReady, TimeProvider time, int limit = 30) : IIpcAuditSink
{
    private readonly Lock _gate = new();
    private DateTimeOffset _window = DateTimeOffset.MinValue;
    private int _written;
    private int _suppressed;

    public int Suppressed
    {
        get
        {
            lock (_gate)
            {
                return _suppressed;
            }
        }
    }

    public async Task RecordAsync(AuditEntry entry, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (!storageReady())
        {
            return;
        }

        int carried;
        lock (_gate)
        {
            var now = time.GetUtcNow();
            if (now - _window >= TimeSpan.FromMinutes(1))
            {
                _window = now;
                _written = 0;
            }

            if (_written >= limit)
            {
                _suppressed++;
                return;
            }

            _written++;
            carried = _suppressed;
            _suppressed = 0;
        }

        var detail = carried == 0 ? entry.Detail : $"{entry.Detail} [{carried} earlier IPC audit entries suppressed by rate limit]";
        await log.AppendAsync(entry with { Detail = detail }, ct).ConfigureAwait(false);
    }
}