using System.Globalization;

using LUAV.Contracts.Ipc;
using LUAV.Service.Hosting;

namespace LUAV.Service.Ipc;

/// <summary>
/// The service's effective configuration as shown on the desktop Settings page. Values come from the bound options the
/// service is actually running with. Library and rule paths are reported only as configured / not configured.
/// </summary>
internal static class ServiceSettingsReport
{
    private const string AdminManaged = "Administrator-managed: appsettings.json in the service folder; restart the service to apply.";

    public static IReadOnlyList<SettingDto> From(LuavServiceOptions o)
    {
        ArgumentNullException.ThrowIfNull(o);
        static string OnOff(bool v) => v ? "On" : "Off";
        var i = o.Inspection;
        return
        [
            new("Sensors", "Process activity", "On", "Always on: lineage and intelligence depend on it."),
            new("Sensors", "Image and module loads", OnOff(o.Sensors.ImageLoads), AdminManaged),
            new("Sensors", "File activity", OnOff(o.Sensors.File), AdminManaged),
            new("Sensors", "Registry activity", OnOff(o.Sensors.Registry), AdminManaged),
            new("Sensors", "Network activity", OnOff(o.Sensors.Network), AdminManaged),
            new("Sensors", "Capture command lines", OnOff(o.CaptureCommandLine), "Command lines can contain secrets; they are stored only as evidence for alerts. " + AdminManaged),
            new("Static inspection", "YARA-X", i.YaraLibraryPath is null ? "Not configured" : "Configured", i.YaraLibraryPath is null ? "Inspection runs without YARA-X and reports it as unavailable. " + AdminManaged : AdminManaged),
            new("Static inspection", "YARA-X rules", i.YaraRulesDirectory is null ? "Not configured" : "Configured", AdminManaged),
            new("Static inspection", "Local hash list", i.HashListPath is null ? "Not configured" : "Configured", AdminManaged),
            new("Static inspection", "Certificate revocation", i.Revocation.ToString(), "CacheOnly never goes online; revocation is reported as unchecked when not verified. " + AdminManaged),
            new("Intelligence", "Alert retention", string.Create(CultureInfo.InvariantCulture, $"{IntelligenceHostService.Retention.TotalDays:0} days"), "Closed alerts and unreferenced records older than this are pruned daily; open alerts are kept. Fixed in this build."),
            new("Intelligence", "Automatic response", "Off", "LUAV does not block, suspend or kill processes in this build."),
            new("Health", "Health check interval", string.Create(CultureInfo.InvariantCulture, $"{o.HealthIntervalSeconds} s"), AdminManaged),
            new("Health", "Health history retention", string.Create(CultureInfo.InvariantCulture, $"{o.HealthRetentionDays} days"), AdminManaged),
            new("Storage", "Data folder", o.ResolvedDataDirectory, "Readable and writable only by SYSTEM and Administrators."),
        ];
    }
}