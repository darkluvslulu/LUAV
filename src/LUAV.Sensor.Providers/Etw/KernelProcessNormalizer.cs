using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>Provider-native fields of a Microsoft-Windows-Kernel-Process event, as read from ETW. Absent payload fields are null.</summary>
/// <param name="EventId">ETW event id (1 = ProcessStart, 2 = ProcessStop).</param>
/// <param name="Timestamp">Event time (UTC).</param>
/// <param name="ProcessId">Subject process id.</param>
/// <param name="SequenceNumber">Subject's kernel process sequence number (unique per boot), if present.</param>
/// <param name="CreateTime">Subject process creation time, if present.</param>
/// <param name="ParentProcessId">Parent process id (start only).</param>
/// <param name="ParentSequenceNumber">Parent's kernel sequence number (start only), if present.</param>
/// <param name="SessionId">Logon session id, if present.</param>
/// <param name="ImagePath">Image path (converted to drive form where possible).</param>
/// <param name="ExitCode">Exit code (stop only).</param>
public readonly record struct KernelProcessRecord(
    int EventId,
    DateTimeOffset Timestamp,
    int ProcessId,
    ulong? SequenceNumber,
    DateTimeOffset? CreateTime,
    int? ParentProcessId,
    ulong? ParentSequenceNumber,
    int? SessionId,
    string? ImagePath,
    int? ExitCode = null);

/// <summary>
/// Normalises Microsoft-Windows-Kernel-Process records into <see cref="ProcessEvent"/>s. Unknown event ids
/// and structurally invalid records return null (counted as rejected); missing optional fields stay null.
/// </summary>
public sealed class KernelProcessNormalizer : IEventNormalizer<KernelProcessRecord>
{
    /// <summary>Microsoft-Windows-Kernel-Process provider GUID.</summary>
    public static readonly Guid ProviderId = new("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");

    /// <summary>WINEVENT_KEYWORD_PROCESS: process start/stop events only.</summary>
    public const ulong ProcessKeyword = 0x10;

    /// <summary>ProcessStart event id.</summary>
    public const int ProcessStartId = 1;

    /// <summary>ProcessStop event id.</summary>
    public const int ProcessStopId = 2;

    /// <inheritdoc />
    public SensorEvent? Normalize(KernelProcessRecord raw, EventEnvelope envelope)
    {
        EventAction? action = raw.EventId switch
        {
            ProcessStartId => EventAction.ProcessStart,
            ProcessStopId => EventAction.ProcessStop,
            _ => null,
        };

        if (action is null || raw.ProcessId < 0 || raw.Timestamp == default)
        {
            return null;
        }

        // A start event's creation time is the event time when the payload omits it.
        var start = raw.CreateTime ?? (action == EventAction.ProcessStart ? raw.Timestamp : null);

        return new ProcessEvent
        {
            EventId = Guid.CreateVersion7(envelope.ReceivedAt),
            SourceId = envelope.SourceId,
            Sequence = envelope.Sequence,
            Timestamp = raw.Timestamp,
            ReceivedAt = envelope.ReceivedAt,
            Action = action.Value,
            Process = new ProcessIdentity(raw.ProcessId, start, raw.SequenceNumber),
            Parent = raw.ParentProcessId is { } ppid and >= 0 ? new ProcessIdentity(ppid, null, raw.ParentSequenceNumber) : null,
            ImagePath = string.IsNullOrWhiteSpace(raw.ImagePath) ? null : raw.ImagePath,
            SessionId = raw.SessionId,
        };
    }
}