using LUAV.Domain.Telemetry;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>
/// Converts Microsoft-Windows-Kernel-Process events into <see cref="SensorEvent"/>s.
/// Pure and provider-session independent so it can be tested without ETW.
/// </summary>
public static class KernelProcessNormalizer
{
    /// <summary>Microsoft-Windows-Kernel-Process provider GUID.</summary>
    public static readonly Guid ProviderId = new("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");

    /// <summary>WINEVENT_KEYWORD_PROCESS: process start/stop events only.</summary>
    public const ulong ProcessKeyword = 0x10;

    /// <summary>ProcessStart event id.</summary>
    public const int ProcessStartId = 1;

    /// <summary>ProcessStop event id.</summary>
    public const int ProcessStopId = 2;

    /// <summary>
    /// Normalises a raw event. Returns <see langword="null"/> for event ids this normaliser does not handle,
    /// rather than guessing at their meaning.
    /// </summary>
    public static SensorEvent? Normalize(
        string sourceId,
        int eventId,
        DateTimeOffset timestamp,
        int processId,
        int? parentProcessId,
        string? imageName)
    {
        var action = eventId switch
        {
            ProcessStartId => "start",
            ProcessStopId => "stop",
            _ => null,
        };

        if (action is null || processId < 0)
        {
            return null;
        }

        return new SensorEvent(
            SensorEventKind.Process,
            timestamp,
            sourceId,
            processId,
            action,
            string.IsNullOrWhiteSpace(imageName) ? null : imageName,
            parentProcessId);
    }
}
