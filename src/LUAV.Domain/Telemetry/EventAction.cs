namespace LUAV.Domain.Telemetry;

/// <summary>
/// Closed vocabulary of normalised actions. Providers that observe something outside this list must
/// drop it (or a new member must be added with an ADR) rather than inventing free-form actions.
/// </summary>
public enum EventAction
{
    /// <summary>A process started.</summary>
    ProcessStart = 1,

    /// <summary>A process exited.</summary>
    ProcessStop,

    /// <summary>A file was created.</summary>
    FileCreate = 100,

    /// <summary>File content was written.</summary>
    FileWrite,

    /// <summary>A file was renamed or moved.</summary>
    FileRename,

    /// <summary>A file was deleted.</summary>
    FileDelete,

    /// <summary>A registry key was created.</summary>
    RegistryCreateKey = 200,

    /// <summary>A registry value was set.</summary>
    RegistrySetValue,

    /// <summary>A registry key or value was deleted.</summary>
    RegistryDelete,

    /// <summary>An outbound connection was attempted or established.</summary>
    NetworkConnect = 300,

    /// <summary>An inbound connection was accepted.</summary>
    NetworkAccept,

    /// <summary>An executable image (EXE or DLL) was mapped into a process.</summary>
    ImageLoad = 400,
}

/// <summary>Helpers for <see cref="EventAction"/>.</summary>
public static class EventActions
{
    /// <summary>Returns the event kind an action belongs to.</summary>
    public static SensorEventKind KindOf(EventAction action) => (int)action switch
    {
        >= 1 and < 100 => SensorEventKind.Process,
        >= 100 and < 200 => SensorEventKind.File,
        >= 200 and < 300 => SensorEventKind.Registry,
        >= 300 and < 400 => SensorEventKind.Network,
        >= 400 and < 500 => SensorEventKind.Image,
        _ => throw new ArgumentOutOfRangeException(nameof(action), action, "Unknown action."),
    };
}