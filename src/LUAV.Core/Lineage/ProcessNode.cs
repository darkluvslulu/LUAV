using LUAV.Domain.Telemetry;

namespace LUAV.Core.Lineage;

/// <summary>
/// One observed process instance. Parent links are object references resolved when the child
/// started, so a later reuse of the parent's PID can never corrupt the lineage.
/// </summary>
public sealed class ProcessNode
{
    internal ProcessNode(ProcessIdentity identity, int? parentProcessId, ProcessNode? parent, string? image, DateTimeOffset startedAt)
    {
        Identity = identity;
        ProcessId = identity.ProcessId;
        ParentProcessId = parentProcessId;
        Parent = parent;
        Image = image;
        StartedAt = startedAt;
    }

    /// <summary>Full process-instance identity (PID plus start time and, if reported, kernel sequence number).</summary>
    public ProcessIdentity Identity { get; }

    /// <summary>Process id.</summary>
    public int ProcessId { get; }

    /// <summary>Parent id as reported by the sensor (may refer to a process LUAV never saw).</summary>
    public int? ParentProcessId { get; }

    /// <summary>The observed parent instance, or <see langword="null"/> if it was not observed.</summary>
    public ProcessNode? Parent { get; }

    /// <summary>Image path, if reported.</summary>
    public string? Image { get; }

    /// <summary>Start time.</summary>
    public DateTimeOffset StartedAt { get; }

    /// <summary>Exit time, if observed.</summary>
    public DateTimeOffset? ExitedAt { get; internal set; }
}