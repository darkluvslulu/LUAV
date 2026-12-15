namespace LUAV.Domain.Telemetry;

/// <summary>
/// Identifies one process instance. Windows reuses PIDs, so a PID alone is ambiguous; the start time
/// disambiguates. <see cref="StartTime"/> is null when the source does not report it.
/// </summary>
/// <param name="ProcessId">Process id.</param>
/// <param name="StartTime">Process creation time, if known.</param>
public readonly record struct ProcessIdentity(int ProcessId, DateTimeOffset? StartTime);
