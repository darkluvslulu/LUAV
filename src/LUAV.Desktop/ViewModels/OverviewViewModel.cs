using LUAV.Contracts.Ipc;

namespace LUAV.Desktop.ViewModels;

/// <summary>
/// Overview. Until the service connection exists (M3) the desktop cannot know protection state, so it
/// says so instead of showing a status it cannot verify.
/// </summary>
internal sealed class OverviewViewModel(BuildInfo build)
{
    public BuildInfo Build { get; } = build;

    public string ProtectionHeadline { get; } = "Not protecting";

    public string ProtectionDetail { get; } =
        "LUAV is in early development. No detection pipeline is active and no threats are blocked. " +
        "Keep Microsoft Defender enabled.";

    public string ConnectionTitle { get; } = "Service connection";

    public string ConnectionState { get; } = "Not available";

    public string ConnectionDetail { get; } =
        $"The secure desktop-to-service channel (named pipe \"{IpcProtocol.PipeName}\", protocol v{IpcProtocol.Version}) is designed and its message format exists, but the transport is implemented in M3. " +
        "Sensor and storage health are visible in the service log until then.";

    public IReadOnlyList<CapabilityRow> Capabilities { get; } =
    [
        new("Process activity sensor (ETW)", "Implemented", "Requires the service running as administrator."),
        new("EICAR test-file detection", "Implemented in engine", "Not reachable from the desktop yet."),
        new("Durable storage and audit log", "Implemented in service", "SQLite with migrations and a hash-chained audit log."),
        new("File, registry, network sensors", "Not implemented", "Planned M6 and later."),
        new("Real-time blocking", "Not implemented", "No kernel driver; user-mode response planned M7."),
        new("ETW Threat-Intelligence, Windows Security Center", "Unavailable", "Restricted to Microsoft Virus Initiative members (ADR-0004)."),
    ];
}

/// <summary>One line in the capability list.</summary>
internal sealed record CapabilityRow(string Name, string State, string Note);