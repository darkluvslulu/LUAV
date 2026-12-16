namespace LUAV.Domain.Telemetry;

/// <summary>
/// Base of every normalised telemetry event. Providers convert native events into one of the derived
/// types; the engine depends only on these types, never on a provider.
/// </summary>
public abstract record SensorEvent
{
    /// <summary>Globally unique id (UUIDv7, time-ordered) used to reference the event as evidence.</summary>
    public required Guid EventId { get; init; }

    /// <summary>Provider that produced the event.</summary>
    public required string SourceId { get; init; }

    /// <summary>
    /// Per-source monotonically increasing number assigned at normalisation. A gap downstream means events
    /// were lost between the provider and the consumer.
    /// </summary>
    public required long Sequence { get; init; }

    /// <summary>When the event occurred, as reported by the source (UTC).</summary>
    public required DateTimeOffset Timestamp { get; init; }

    /// <summary>When LUAV received the event (UTC). Large skew from <see cref="Timestamp"/> indicates backlog.</summary>
    public required DateTimeOffset ReceivedAt { get; init; }

    /// <summary>Normalised action.</summary>
    public required EventAction Action { get; init; }

    /// <summary>The process the event is attributed to (the actor), if known.</summary>
    public ProcessIdentity? Process { get; init; }

    /// <summary>
    /// Optional provider-supplied correlation id (e.g. an activity id) linking related events.
    /// Engine-level correlation is computed later and does not rely on this.
    /// </summary>
    public Guid? CorrelationId { get; init; }

    /// <summary>Event category, derived from <see cref="Action"/>.</summary>
    public SensorEventKind Kind => EventActions.KindOf(Action);
}

/// <summary>Process start/stop. <see cref="SensorEvent.Process"/> is the subject process.</summary>
public sealed record ProcessEvent : SensorEvent
{
    /// <summary>Parent process; <see cref="ProcessIdentity.StartTime"/> is usually unknown at source.</summary>
    public ProcessIdentity? Parent { get; init; }

    /// <summary>Image path in drive-letter form where resolvable.</summary>
    public string? ImagePath { get; init; }

    /// <summary>Command line, if available (see <see cref="Enrichment"/>).</summary>
    public string? CommandLine { get; init; }

    /// <summary>User SID string (e.g. <c>S-1-5-18</c>), if available.</summary>
    public string? UserSid { get; init; }

    /// <summary>Windows logon session id, if the source reports it.</summary>
    public int? SessionId { get; init; }

    /// <summary>
    /// How <see cref="CommandLine"/> and <see cref="UserSid"/> were obtained. They come from a best-effort query of
    /// the live process after the event; a missing value is explained here rather than guessed.
    /// </summary>
    public EnrichmentStatus Enrichment { get; init; } = EnrichmentStatus.NotAttempted;
}

/// <summary>Outcome of querying a live process for fields the event itself does not carry.</summary>
public enum EnrichmentStatus
{
    /// <summary>No query was made (e.g. stop events).</summary>
    NotAttempted,

    /// <summary>All queried fields obtained from the verified process instance.</summary>
    Complete,

    /// <summary>Some fields obtained; others were denied.</summary>
    Partial,

    /// <summary>The process had already exited; fields unavailable.</summary>
    ProcessExited,

    /// <summary>The PID now belongs to a different process instance; nothing was attached.</summary>
    IdentityMismatch,

    /// <summary>Access denied (e.g. protected process).</summary>
    AccessDenied,
}

/// <summary>File system activity by <see cref="SensorEvent.Process"/>.</summary>
public sealed record FileEvent : SensorEvent
{
    /// <summary>Affected path.</summary>
    public required string Path { get; init; }

    /// <summary>Destination path for renames.</summary>
    public string? NewPath { get; init; }
}

/// <summary>Registry activity by <see cref="SensorEvent.Process"/>.</summary>
public sealed record RegistryEvent : SensorEvent
{
    /// <summary>
    /// Key path. When <see cref="KeyPathComplete"/> is true it is rooted (e.g. <c>HKLM\SOFTWARE\...</c>); otherwise it is
    /// only the part the provider named (e.g. <c>Software\Run</c>) and its root is unknown. Never filled in by guessing.
    /// </summary>
    public required string KeyPath { get; init; }

    /// <summary>
    /// False when the provider named the key relative to a handle opened before tracing began, so the root is unknown.
    /// Detection must treat a partial path as weaker evidence than a complete one.
    /// </summary>
    public bool KeyPathComplete { get; init; } = true;

    /// <summary>Value name, if the action concerns a value.</summary>
    public string? ValueName { get; init; }
}

/// <summary>Transport protocol of a network event.</summary>
public enum NetworkTransport
{
    /// <summary>TCP.</summary>
    Tcp,

    /// <summary>UDP.</summary>
    Udp,
}

/// <summary>Network activity by <see cref="SensorEvent.Process"/>.</summary>
public sealed record NetworkEvent : SensorEvent
{
    /// <summary>Transport.</summary>
    public required NetworkTransport Transport { get; init; }

    /// <summary>Local endpoint.</summary>
    public required System.Net.IPEndPoint Local { get; init; }

    /// <summary>Remote endpoint.</summary>
    public required System.Net.IPEndPoint Remote { get; init; }
}
/// <summary>An executable image (EXE or DLL) mapped into <see cref="SensorEvent.Process"/>.</summary>
public sealed record ImageLoadEvent : SensorEvent
{
    /// <summary>Path of the image as reported by the provider (drive-letter form when it could be converted).</summary>
    public required string Path { get; init; }

    /// <summary>Base address the image was mapped at, when reported.</summary>
    public ulong? ImageBase { get; init; }

    /// <summary>Mapped size in bytes, when reported.</summary>
    public ulong? ImageSize { get; init; }
}