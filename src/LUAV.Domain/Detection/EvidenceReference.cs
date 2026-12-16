using LUAV.Domain.Results;

namespace LUAV.Domain.Detection;

/// <summary>What an evidence reference points to.</summary>
public enum EvidenceKind
{
    /// <summary>A normalised telemetry event (<c>SensorEvent.EventId</c>).</summary>
    TelemetryEvent,

    /// <summary>File content, by SHA-256.</summary>
    FileContent,

    /// <summary>An audit record id.</summary>
    AuditRecord,

    /// <summary>A static-inspection finding id (see <c>LUAV.Domain.Inspection.Finding</c>).</summary>
    InspectionFinding,

    /// <summary>An archive member inspected as part of the same result; the id is the member's scan id.</summary>
    ArchiveMember,
}

/// <summary>A pointer to preserved evidence supporting a detection. The evidence itself is stored separately.</summary>
public sealed record EvidenceReference
{
    private EvidenceReference(EvidenceKind kind, string id, string? note)
    {
        Kind = kind;
        Id = id;
        Note = note;
    }

    /// <summary>Kind.</summary>
    public EvidenceKind Kind { get; }

    /// <summary>Identifier within the kind (event GUID, SHA-256, audit id).</summary>
    public string Id { get; }

    /// <summary>Optional short note, e.g. "matched at offset 0".</summary>
    public string? Note { get; }

    /// <summary>Creates a validated reference.</summary>
    public static Result<EvidenceReference> Create(EvidenceKind kind, string id, string? note = null)
    {
        if (!Enum.IsDefined(kind))
        {
            return Error.Validation("evidence.kind.invalid", "Unknown evidence kind.");
        }

        if (string.IsNullOrWhiteSpace(id) || id.Length > 128)
        {
            return Error.Validation("evidence.id.invalid", "Evidence id is required and at most 128 characters.");
        }

        if (note is { Length: > 512 })
        {
            return Error.Validation("evidence.note.too_long", "Evidence note is at most 512 characters.");
        }

        return new EvidenceReference(kind, id, note);
    }
}