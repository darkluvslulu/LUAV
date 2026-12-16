using LUAV.Core.Sensors;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Providers.Etw;

namespace LUAV.Sensor.Providers;

/// <summary>Sensors that are known but not running here: not implemented yet, or switched off. Never faked.</summary>
public static class SensorCatalog
{
    /// <summary>Planned providers with no implementation yet.</summary>
    public static IReadOnlyList<SensorDescriptor> Unavailable() =>
    [
        new("eventlog.security", "Windows Event Log (Security/System)", Set(SensorEventKind.Process), SensorImplementation.NotImplemented, "planned"),
    ];

    /// <summary>Descriptor for an implemented ETW sensor that configuration switched off.</summary>
    public static SensorDescriptor Disabled(string sourceId, string configurationKey) => sourceId switch
    {
        EtwImageLoadEventSource.Id => new(sourceId, "Image loads (ETW Kernel-Process)", Set(SensorEventKind.Image), SensorImplementation.DisabledByConfiguration, configurationKey),
        EtwFileEventSource.Id => new(sourceId, "File activity (ETW Kernel-File)", Set(SensorEventKind.File), SensorImplementation.DisabledByConfiguration, configurationKey),
        EtwRegistryEventSource.Id => new(sourceId, "Registry activity (ETW Kernel-Registry)", Set(SensorEventKind.Registry), SensorImplementation.DisabledByConfiguration, configurationKey),
        EtwNetworkEventSource.Id => new(sourceId, "Network connections (ETW Kernel-Network)", Set(SensorEventKind.Network), SensorImplementation.DisabledByConfiguration, configurationKey),
        _ => throw new ArgumentOutOfRangeException(nameof(sourceId), sourceId, "Unknown sensor."),
    };

    private static HashSet<SensorEventKind> Set(params SensorEventKind[] kinds) => [.. kinds];
}