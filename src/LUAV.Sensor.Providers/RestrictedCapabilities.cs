using LUAV.Core.Health;
using LUAV.Domain.Health;
using LUAV.Sensor.Contracts;
using LUAV.Windows.Security;

namespace LUAV.Sensor.Providers;

/// <summary>
/// Descriptors for Windows security capabilities restricted to eligible anti-malware vendors. None is
/// implemented or simulated (ADR-0004). Eligibility statements summarise Microsoft's public documentation and
/// are tracked as "to verify" in the risk register; the current status uses real checks where Windows offers one.
/// </summary>
public static class RestrictedCapabilities
{
    /// <summary>Evaluates every restricted capability for this process.</summary>
    public static IReadOnlyList<RestrictedCapability> Evaluate()
    {
        var protectedNow = ProcessProtection.IsCurrentProcessProtected();
        var pplStatus = protectedNow switch
        {
            true => "This process reports a protection level, but LUAV has no anti-malware PPL integration; treated as unavailable.",
            false => "Checked: this process is not a protected process (protection level NONE).",
            null => "Protection level could not be queried on this Windows version.",
        };

        return
        [
            new(
                "etw-ti",
                "ETW Threat-Intelligence provider",
                CapabilityAvailability.Unavailable,
                ["Consumer must run as an anti-malware Protected Process Light (AM-PPL)", "AM-PPL requires an ELAM driver signed by Microsoft (Microsoft Virus Initiative membership)"],
                "Not attempted: LUAV is not an AM-PPL process. " + pplStatus,
                ["Microsoft Virus Initiative membership", "Microsoft-signed ELAM driver declaring LUAV's signing certificate", "Service running as AM-PPL"],
                ["No kernel-sourced visibility of memory allocation/protection changes, APC/thread injection, or remote memory writes", "Injection and process-tampering detection relies on weaker user-mode signals"]),
            new(
                "am-ppl",
                "Anti-malware Protected Process Light",
                CapabilityAvailability.Unavailable,
                ["Service binaries signed with a certificate declared in a Microsoft-signed ELAM driver", "ELAM driver signing requires Microsoft Virus Initiative membership"],
                pplStatus,
                ["Microsoft Virus Initiative membership", "ELAM driver and resource section declaring LUAV's certificates"],
                ["An administrator (or malware running as one) can stop, suspend or tamper with the LUAV service; LUAV can detect and report this but not prevent it"]),
            new(
                "elam",
                "Early Launch Anti-Malware driver",
                CapabilityAvailability.Unavailable,
                ["Kernel driver signed through Microsoft's ELAM program (Microsoft Virus Initiative membership)", "Windows Hardware Compatibility Program requirements for the driver"],
                "No ELAM driver exists in LUAV (kernel development policy, ADR-0013).",
                ["Microsoft Virus Initiative membership", "ELAM driver development, certification and signing"],
                ["No visibility of boot-start drivers before LUAV starts", "Prerequisite for AM-PPL is not met"]),
            new(
                "wesp",
                "Windows Endpoint Security Platform / Security Center registration",
                CapabilityAvailability.Unavailable,
                ["Registration APIs are available only to Microsoft Virus Initiative members"],
                "Not registered: LUAV does not call Security Center registration APIs and does not affect Microsoft Defender.",
                ["Microsoft Virus Initiative membership"],
                ["Windows Security does not list LUAV as an antivirus provider", "Microsoft Defender remains the registered provider (intended: LUAV must not disable it)"]),
        ];
    }
}

/// <summary>Reports each restricted capability as an Unavailable health component (<c>capability:&lt;id&gt;</c>).</summary>
public sealed class RestrictedCapabilityHealth : IHealthContributor
{
    private readonly IReadOnlyList<RestrictedCapability> _capabilities = RestrictedCapabilities.Evaluate();

    /// <summary>The evaluated descriptors.</summary>
    public IReadOnlyList<RestrictedCapability> Capabilities => _capabilities;

    /// <inheritdoc />
    public IEnumerable<ComponentHealth> CheckHealth(DateTimeOffset now) =>
        _capabilities.Select(c => new ComponentHealth(
            "capability:" + c.Id,
            HealthStatus.Unavailable,
            $"{c.CurrentStatus} Missing: {string.Join(", ", c.MissingPrerequisites)}.",
            now));
}