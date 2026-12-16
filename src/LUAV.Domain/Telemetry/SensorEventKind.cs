namespace LUAV.Domain.Telemetry;

/// <summary>Broad category of a normalised telemetry event.</summary>
public enum SensorEventKind
{
    /// <summary>Process creation or termination.</summary>
    Process,

    /// <summary>File system activity.</summary>
    File,

    /// <summary>Registry activity.</summary>
    Registry,

    /// <summary>Network activity.</summary>
    Network,

    /// <summary>Executable image (EXE or DLL) loads.</summary>
    Image,
}