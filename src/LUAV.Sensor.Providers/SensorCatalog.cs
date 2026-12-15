using LUAV.Core.Sensors;
using LUAV.Domain.Telemetry;

namespace LUAV.Sensor.Providers;

/// <summary>
/// Sensors LUAV plans or cannot use, described so they are reported as Unavailable with a reason.
/// No event source exists for any of these; none produce events.
/// </summary>
public static class SensorCatalog
{
    /// <summary>Returns descriptors for sensors without a provider.</summary>
    public static IReadOnlyList<SensorDescriptor> Unavailable() =>
    [
        new("etw.kernel-file", "File activity (ETW Kernel-File)", Set(SensorEventKind.File), SensorImplementation.NotImplemented, "planned M6"),
        new("etw.kernel-registry", "Registry activity (ETW Kernel-Registry)", Set(SensorEventKind.Registry), SensorImplementation.NotImplemented, "planned M6"),
        new("etw.kernel-network", "Network activity (ETW Kernel-Network)", Set(SensorEventKind.Network), SensorImplementation.NotImplemented, "planned"),
        new("eventlog.security", "Windows Event Log (Security/System)", Set(SensorEventKind.Process), SensorImplementation.NotImplemented, "planned M6"),
        new("etw.threat-intelligence", "ETW Threat-Intelligence", Set(SensorEventKind.Process), SensorImplementation.EligibilityGated, "AM-PPL (Microsoft Virus Initiative membership)"),
        new("wesp", "Windows Endpoint Security Platform", Set(), SensorImplementation.EligibilityGated, "Microsoft Virus Initiative membership"),
    ];

    private static HashSet<SensorEventKind> Set(params SensorEventKind[] kinds) => [.. kinds];
}