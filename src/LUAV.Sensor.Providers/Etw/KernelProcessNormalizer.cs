using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>Provider-native fields of a Microsoft-Windows-Kernel-Process event, as read from ETW.</summary>
/// <param name="EventId">ETW event id.</param>
/// <param name="Timestamp">Event time (UTC).</param>
/// <param name="ProcessId">Subject process id.</param>
/// <param name="CreateTime">Subject process creation time, if present in the payload.</param>
/// <param name="ParentProcessId">Parent process id, if present.</param>
/// <param name="ImagePath">Image path (already converted to drive form where possible).</param>
public readonly record struct KernelProcessRecord(
    int EventId,
    DateTimeOffset Timestamp,
    int ProcessId,
    DateTimeOffset? CreateTime,
    int? ParentProcessId,
    string? ImagePath);

/// <summary>
/// Normalises Microsoft-Windows-Kernel-Process records into <see cref="ProcessEvent"/>s.
/// Unknown event ids return null, never a guess.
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

        if (action is null || raw.ProcessId < 0)
        {
            return null;
        }

        // For a start event the event time is the creation time when the payload omits it.
        var start = raw.CreateTime ?? (action == EventAction.ProcessStart ? raw.Timestamp : null);

        return new ProcessEvent
        {
            EventId = Guid.CreateVersion7(envelope.ReceivedAt),
            SourceId = envelope.SourceId,
            Sequence = envelope.Sequence,
            Timestamp = raw.Timestamp,
            ReceivedAt = envelope.ReceivedAt,
            Action = action.Value,
            Process = new ProcessIdentity(raw.ProcessId, start),
            Parent = raw.ParentProcessId is { } ppid ? new ProcessIdentity(ppid, null) : null,
            ImagePath = string.IsNullOrWhiteSpace(raw.ImagePath) ? null : raw.ImagePath,
        };
    }
}
