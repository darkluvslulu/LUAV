namespace LUAV.Domain.Telemetry;

/// <summary>
/// Identifies one process instance. Windows reuses PIDs, so a PID alone is never an identity.
/// Two identities are the same process only if their PIDs match and their start times (and, when both
/// are known, their kernel sequence numbers) match. See <see cref="SameInstanceAs"/>.
/// </summary>
/// <param name="ProcessId">Process id (reused by Windows after exit).</param>
/// <param name="StartTime">Process creation time (UTC), if known.</param>
/// <param name="SequenceNumber">Kernel process sequence number (unique per boot), if the source reports it.</param>
public readonly record struct ProcessIdentity(int ProcessId, DateTimeOffset? StartTime, ulong? SequenceNumber = null)
{
    /// <summary>
    /// True only when both identities provably denote the same process instance. Returns false when the
    /// evidence is insufficient (e.g. a start time is unknown), because a matching PID proves nothing.
    /// </summary>
    public bool SameInstanceAs(ProcessIdentity other)
    {
        if (ProcessId != other.ProcessId)
        {
            return false;
        }

        if (SequenceNumber is { } a && other.SequenceNumber is { } b)
        {
            return a == b;
        }

        return StartTime is { } s && other.StartTime is { } t && s == t;
    }

    /// <summary>Stable string key, e.g. <c>1234@2026-01-01T00:00:00.0000000Z</c> or <c>1234#seq</c>; null when not unique.</summary>
    public string? InstanceKey => SequenceNumber is { } seq
        ? $"{ProcessId}#{seq}"
        : StartTime is { } st ? $"{ProcessId}@{st.UtcDateTime:O}" : null;
}