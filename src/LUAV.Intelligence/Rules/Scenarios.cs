using System.Text.RegularExpressions;

using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;
using LUAV.Domain.Intelligence;
using LUAV.Domain.Telemetry;
using LUAV.Intelligence.Graph;

namespace LUAV.Intelligence.Rules;

/// <summary>
/// Scenario A: a process runs an image that M5 flagged. If the image was created or written by another process shortly
/// before, that is stated and strengthens the finding. Clean, unknown or failed inspections produce nothing.
/// </summary>
public sealed class FlaggedImageExecutionRule : IBehaviourRule
{
    /// <inheritdoc />
    public BehaviourRuleDescriptor Descriptor { get; } = new(
        "execution.flagged-image", 1, "Flagged program executed",
        "A process ran an image that M5 static inspection classified Suspicious or Malicious, optionally created by another process shortly before.",
        "execution", Severity.High, [EventAction.ProcessStart, EventAction.FileCreate, EventAction.FileWrite],
        "Process start; a valid (unchanged since inspection) M5 result for the image; optionally the file creation by another instance.",
        TimeSpan.FromMinutes(10),
        "Malicious inspection 0.85, Suspicious 0.55; +0.10 when a different instance created the file within the window (cap 0.95).",
        "Developer builds and unsigned in-house tools can be Suspicious; M5 never flags on one weak indicator.",
        ["A-dropped-execution", "normal-execution"]);

    /// <inheritdoc />
    public IEnumerable<BehaviourFinding> Evaluate(RuleTrigger trigger, RuleContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var subjects = trigger switch
        {
            EventTrigger { Event: ProcessEvent { Action: EventAction.ProcessStart }, Process: var p } => [p],
            InspectionTrigger i => i.Images,
            _ => [],
        };

        foreach (var p in subjects)
        {
            if (p.ImagePath is null || context.Files.Get(p.ImagePath) is not { } file || file.ValidInspection is not { } inspection || !Ev.Flagged(inspection))
            {
                continue;
            }

            var malicious = inspection.Verdict == InspectionVerdict.Malicious;
            var confidence = malicious ? 0.85 : 0.55;
            var evidence = new List<IntelEvidence> { Ev.Inspection(inspection, $"M5: {inspection.Verdict} — {inspection.Reason}") };
            if (p.StartEvent is { } se)
            {
                evidence.Add(Ev.Event(se, EvidenceNature.Observed, p.Started ?? trigger.At, $"Process {p.ProcessId} started {Ev.Name(p.ImagePath)}"));
            }

            var dropped = string.Empty;
            var origin = file.Written is { } w && (file.Created is null || w.At > file.Created.Value.At) ? file.Written : file.Created;
            if (origin is { } o && o.Process != p.Key && p.Started is { } started && started - o.At <= Descriptor.Window && started >= o.At)
            {
                confidence += 0.10;
                evidence.Add(Ev.Event(o.Event, EvidenceNature.Observed, o.At, $"File written by instance {o.Process}"));
                if (context.Graph.Get(o.Process) is { } creator)
                {
                    evidence.Add(Ev.Process(creator, EvidenceNature.Correlated, $"Creator {Ev.Name(creator.ImagePath)} (pid {creator.ProcessId})"));
                }

                dropped = $" It was written {(started - o.At).TotalSeconds:0} s earlier by {Ev.Name(context.Graph.Get(o.Process)?.ImagePath)}.";
            }

            yield return Ev.Finding(Descriptor, malicious ? Severity.High : Severity.Medium, Math.Min(confidence, 0.95), p, p.Started ?? trigger.At,
                $"{Ev.Name(p.ImagePath)} ran, and M5 classified its image {inspection.Verdict}.{dropped}", evidence);
        }
    }
}

/// <summary>Weak supporting signal: a program ran from a folder ordinary users can write to.</summary>
public sealed class UserWritableExecutionRule : IBehaviourRule
{
    /// <inheritdoc />
    public BehaviourRuleDescriptor Descriptor { get; } = new(
        "execution.user-writable-location", 1, "Program ran from a user-writable folder",
        "A process image is in Temp, Downloads, Public, AppData or the recycle bin. Weak: counts only alongside other indicators.",
        "execution.location", Severity.Low, [EventAction.ProcessStart], "Process start with an image path.", TimeSpan.Zero,
        "Fixed 0.20 (weak; never alerts alone).",
        "Very common: installers, portable tools, per-user apps (Teams, Discord) and updaters run from AppData.",
        ["G-multi-stage", "normal-execution"]);

    /// <inheritdoc />
    public IEnumerable<BehaviourFinding> Evaluate(RuleTrigger trigger, RuleContext context)
    {
        if (trigger is EventTrigger { Event: ProcessEvent { Action: EventAction.ProcessStart } e, Process: var p } && Ev.UserWritable(p.ImagePath))
        {
            yield return Ev.Finding(Descriptor, Severity.Low, 0.20, p, e.Timestamp, $"{Ev.Name(p.ImagePath)} ran from {Path.GetDirectoryName(p.ImagePath)}.",
                [Ev.Event(e.EventId, EvidenceNature.Observed, e.Timestamp, "Process start")], weak: true);
        }
    }
}

/// <summary>Scenario B: a document application or browser starts a shell or script host.</summary>
public sealed class SuspiciousAncestryRule : IBehaviourRule
{
    private static readonly HashSet<string> DocumentApps = new(StringComparer.OrdinalIgnoreCase)
    { "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe", "acrord32.exe", "acrobat.exe" };

    private static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase)
    { "msedge.exe", "chrome.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe" };

    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase)
    { "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe" };

    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    { "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe" };

    /// <inheritdoc />
    public BehaviourRuleDescriptor Descriptor { get; } = new(
        "lineage.unusual-parent", 1, "Shell started by a document app or browser",
        "A document application started a shell or LOLBin, or a browser started a script host. Requires the parent's start to have been observed.",
        "lineage", Severity.High, [EventAction.ProcessStart], "Child start with an observed parent instance and both image paths.", TimeSpan.Zero,
        "Document app → shell 0.70 (High); browser → script host 0.55 (Medium). No finding when the parent instance was not observed.",
        "Macro-based business workflows, some add-ins and PDF printing helpers; browser helpers rarely start script hosts.",
        ["B-ancestry", "incomplete-lineage", "normal-execution"]);

    /// <inheritdoc />
    public IEnumerable<BehaviourFinding> Evaluate(RuleTrigger trigger, RuleContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (trigger is not EventTrigger { Event: ProcessEvent { Action: EventAction.ProcessStart } e, Process: var child }
            || child.ParentKey is null || context.Graph.Get(child.ParentKey) is not { } parent)
        {
            yield break;
        }

        var doc = DocumentApps.Contains(parent.ImageName) && Shells.Contains(child.ImageName);
        var web = Browsers.Contains(parent.ImageName) && ScriptHosts.Contains(child.ImageName);
        if (!doc && !web)
        {
            yield break;
        }

        var evidence = new List<IntelEvidence>
        {
            Ev.Event(e.EventId, EvidenceNature.Observed, e.Timestamp, $"{child.ImageName} started (pid {child.ProcessId})"),
            Ev.Process(parent, EvidenceNature.Correlated, $"Parent instance {parent.ImageName} (pid {parent.ProcessId}), observed start"),
        };
        if (parent.StartEvent is { } ps)
        {
            evidence.Add(Ev.Event(ps, EvidenceNature.Observed, parent.Started ?? e.Timestamp, $"{parent.ImageName} started"));
        }

        yield return Ev.Finding(Descriptor, doc ? Severity.High : Severity.Medium, doc ? 0.70 : 0.55, child, e.Timestamp,
            $"{parent.ImageName} started {child.ImageName}{(child.CommandLine is { } c ? $": {c}" : string.Empty)}", evidence);
    }
}

/// <summary>Scenario C: a process loaded a module that M5 flagged.</summary>
public sealed class FlaggedModuleLoadRule : IBehaviourRule
{
    /// <inheritdoc />
    public BehaviourRuleDescriptor Descriptor { get; } = new(
        "module.flagged-load", 1, "Flagged module loaded",
        "A process loaded a DLL or other image that M5 classified Suspicious or Malicious (inspection still valid for the file).",
        "module", Severity.High, [EventAction.ImageLoad], "Image-load event and a valid M5 result for the module path.", TimeSpan.Zero,
        "Malicious 0.80, Suspicious 0.50.",
        "Unsigned plugins and in-house DLLs may be Suspicious. This does not detect injection that bypasses the loader.",
        ["C-module-load"]);

    /// <inheritdoc />
    public IEnumerable<BehaviourFinding> Evaluate(RuleTrigger trigger, RuleContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var cases = trigger switch
        {
            EventTrigger { Event: ImageLoadEvent i, Process: var p } => [(p, i.Path, (Guid?)i.EventId, i.Timestamp)],
            InspectionTrigger t => t.Loaders.Select(p => (p, t.Path, (Guid?)null, t.Completed)).ToList(),
            _ => [],
        };

        foreach (var (p, path, loadEvent, at) in cases)
        {
            if (context.Files.Get(path)?.ValidInspection is not { } inspection || !Ev.Flagged(inspection) || string.Equals(path, p.ImagePath, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var malicious = inspection.Verdict == InspectionVerdict.Malicious;
            var evidence = new List<IntelEvidence> { Ev.Inspection(inspection, $"M5: {inspection.Verdict} — {inspection.Reason}") };
            evidence.Add(loadEvent is { } le
                ? Ev.Event(le, EvidenceNature.Observed, at, $"{p.ImageName} loaded {Ev.Name(path)}")
                : Ev.Process(p, EvidenceNature.Correlated, $"{p.ImageName} had loaded {Ev.Name(path)} before the inspection finished"));
            yield return Ev.Finding(Descriptor, malicious ? Severity.High : Severity.Medium, malicious ? 0.80 : 0.50, p, at,
                $"{p.ImageName} (pid {p.ProcessId}) loaded {Ev.Name(path)}, which M5 classified {inspection.Verdict}.", evidence);
        }
    }
}

/// <summary>
/// Scenario D: a script host started with command-line indicators of hidden, encoded or downloaded content, or running a
/// script from a user-writable folder. Command lines only: script content is not visible without a script provider.
/// </summary>
public sealed partial class ScriptContextRule : IBehaviourRule
{
    private static readonly HashSet<string> Hosts = new(StringComparer.OrdinalIgnoreCase)
    { "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe" };

    /// <inheritdoc />
    public BehaviourRuleDescriptor Descriptor { get; } = new(
        "script.unusual-context", 1, "Script host with suspicious command line",
        "PowerShell, WSH or MSHTA started with encoded/hidden/download indicators or a script in a user-writable folder.",
        "script", Severity.Medium, [EventAction.ProcessStart], "Process start with a captured command line.", TimeSpan.Zero,
        "0.40 for one indicator, +0.15 per additional distinct indicator (cap 0.80). An encoded command alone is weak.",
        "Management agents (SCCM, Intune) use -EncodedCommand; logon scripts run from shares. No finding without a command line.",
        ["D-script", "normal-execution"]);

    /// <inheritdoc />
    public IEnumerable<BehaviourFinding> Evaluate(RuleTrigger trigger, RuleContext context)
    {
        if (trigger is not EventTrigger { Event: ProcessEvent { Action: EventAction.ProcessStart, CommandLine: { } cmd } e, Process: var p } || !Hosts.Contains(p.ImageName))
        {
            yield break;
        }

        var indicators = new List<string>();
        if (Encoded().IsMatch(cmd))
        {
            indicators.Add("encoded command");
        }

        if (Hidden().IsMatch(cmd))
        {
            indicators.Add("hidden window");
        }

        if (Download().IsMatch(cmd))
        {
            indicators.Add("download-and-run");
        }

        if (p.ImageName == "mshta.exe" && RemoteOrInline().IsMatch(cmd))
        {
            indicators.Add("remote or inline HTA");
        }

        if (p.ImageName is "wscript.exe" or "cscript.exe" or "powershell.exe" or "pwsh.exe" && Ev.UserWritable(cmd) && ScriptFile().IsMatch(cmd))
        {
            indicators.Add("script in a user-writable folder");
        }

        if (indicators.Count == 0)
        {
            yield break;
        }

        var weak = indicators is ["encoded command"];
        yield return Ev.Finding(Descriptor, Severity.Medium, Math.Min(0.40 + (0.15 * (indicators.Count - 1)), 0.80), p, e.Timestamp,
            $"{p.ImageName} started with {string.Join(", ", indicators)}.",
            [Ev.Event(e.EventId, EvidenceNature.Observed, e.Timestamp, "Command line: " + cmd)], weak);
    }

    [GeneratedRegex(@"(?:^|\s)[-/]e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Encoded();

    [GeneratedRegex(@"(?:^|\s)[-/]w(?:indowstyle)?\s+h(?:idden)?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Hidden();

    [GeneratedRegex(@"(?:downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Download();

    [GeneratedRegex(@"(?:https?://|javascript:|vbscript:)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RemoteOrInline();

    [GeneratedRegex(@"\.(?:js|jse|vbs|vbe|wsf|ps1|hta)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptFile();
}

/// <summary>Scenario E: a change to an autostart or hijack location in the registry.</summary>
public sealed class RegistryPersistenceRule : IBehaviourRule
{
    private static readonly (string Suffix, string? Value, string What)[] Locations =
    [
        (@"\Software\Microsoft\Windows\CurrentVersion\Run", null, "Run key"),
        (@"\Software\Microsoft\Windows\CurrentVersion\RunOnce", null, "RunOnce key"),
        (@"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", null, "policy Run key"),
        (@"\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", "Winlogon shell"),
        (@"\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", "Winlogon userinit"),
        (@"\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", null, "Run key (32-bit view)"),
    ];

    /// <inheritdoc />
    public BehaviourRuleDescriptor Descriptor { get; } = new(
        "registry.persistence", 1, "Autostart registry location changed",
        "A value was set in a Run/RunOnce/Winlogon autostart location, an Image File Execution Options Debugger, or a service ImagePath.",
        "persistence", Severity.Medium, [EventAction.RegistrySetValue, EventAction.RegistryCreateKey],
        "Registry event with key path (complete or partial) and value name, attributed to a process instance.", TimeSpan.Zero,
        "0.50 with a complete key path, 0.35 with a partial path. Weak when the writer runs from an installed-software folder.",
        "Installers and updaters write Run keys and service ImagePaths routinely; those writers are marked weak.",
        ["E-registry", "normal-execution"]);

    /// <inheritdoc />
    public IEnumerable<BehaviourFinding> Evaluate(RuleTrigger trigger, RuleContext context)
    {
        if (trigger is not EventTrigger { Event: RegistryEvent { Action: EventAction.RegistrySetValue } r, Process: var p })
        {
            yield break;
        }

        var key = r.KeyPath.TrimEnd('\\');
        var what = Locations.FirstOrDefault(l => key.EndsWith(l.Suffix, StringComparison.OrdinalIgnoreCase) && (l.Value is null || string.Equals(l.Value, r.ValueName, StringComparison.OrdinalIgnoreCase))).What;
        if (what is null && key.Contains(@"\Image File Execution Options\", StringComparison.OrdinalIgnoreCase) && string.Equals(r.ValueName, "Debugger", StringComparison.OrdinalIgnoreCase))
        {
            what = "Image File Execution Options debugger";
        }

        if (what is null && key.Contains(@"ControlSet", StringComparison.OrdinalIgnoreCase) && key.Contains(@"\Services\", StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.ValueName, "ImagePath", StringComparison.OrdinalIgnoreCase))
        {
            what = "service ImagePath";
        }

        if (what is null)
        {
            yield break;
        }

        var installed = Ev.Installed(p.ImagePath);
        yield return Ev.Finding(Descriptor, Severity.Medium, r.KeyPathComplete ? 0.50 : 0.35, p, r.Timestamp,
            $"{(p.ImagePath is null ? $"pid {p.ProcessId}" : p.ImageName)} set {what}: {r.KeyPath}\\{r.ValueName}{(r.KeyPathComplete ? string.Empty : " (partial key path)")}.",
            [Ev.Event(r.EventId, EvidenceNature.Observed, r.Timestamp, $"{what}: value {r.ValueName}")], weak: installed);
    }
}

/// <summary>
/// Scenario F: network activity correlated with a process that already has a non-weak finding or a flagged image, or
/// with a locally listed indicator address; and repeated connections from a program in a user-writable folder.
/// </summary>
public sealed class ProcessNetworkRule : IBehaviourRule
{
    private readonly Dictionary<(string Process, string Remote), (int Count, DateTimeOffset First)> _repeats = [];

    /// <inheritdoc />
    public BehaviourRuleDescriptor Descriptor { get; } = new(
        "network.process-correlation", 1, "Network activity from a flagged process",
        "A process with a non-weak finding or flagged image connected out; or a listed indicator address; or 20+ connections to one endpoint in 5 minutes from a user-writable program.",
        "network", Severity.Medium, [EventAction.NetworkConnect, EventAction.NetworkAccept], "Network event attributed to an instance; prior findings or inspection.", TimeSpan.FromMinutes(5),
        "Flagged process 0.50; listed indicator 0.70; repeated connections 0.25 (weak).",
        "No DNS or TLS visibility: endpoints are IP:port only. Repeated connections are normal for many updaters.",
        ["F-network", "normal-execution"]);

    /// <inheritdoc />
    public IEnumerable<BehaviourFinding> Evaluate(RuleTrigger trigger, RuleContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (trigger is not EventTrigger { Event: NetworkEvent n, Process: var p })
        {
            yield break;
        }

        var remote = n.Remote.ToString();
        var ev = Ev.Event(n.EventId, EvidenceNature.Observed, n.Timestamp, $"{n.Action} {n.Transport} {n.Local} → {remote}");
        if (context.Indicators?.Match(n.Remote.Address) is { } listed)
        {
            yield return Ev.Finding(Descriptor, Severity.High, 0.70, p, n.Timestamp, $"{p.ImageName} (pid {p.ProcessId}) connected with listed address {n.Remote.Address}: {listed}.", [ev], group: "network.indicator");
        }

        var prior = context.FindingsFor(p.Key).Where(f => !f.Weak && f.Category != Descriptor.Category).ToList();
        var image = p.ImagePath is null ? null : context.Files.Get(p.ImagePath)?.ValidInspection;
        if (prior.Count > 0 || Ev.Flagged(image))
        {
            var why = prior.Count > 0 ? $"has finding {prior[0].RuleId}" : $"has an image M5 classified {image!.Verdict}";
            yield return Ev.Finding(Descriptor, Severity.Medium, 0.50, p, n.Timestamp, $"{p.ImageName} (pid {p.ProcessId}), which {why}, connected to {remote}.",
                [ev, Ev.Process(p, EvidenceNature.Correlated, "Attributed by PID and time")],
                group: prior.Count > 0 ? prior[0].IndependenceGroup : "execution"); // derived from that finding: not independent evidence
        }

        if (n.Action == EventAction.NetworkConnect && Ev.UserWritable(p.ImagePath))
        {
            var k = (p.Key, remote);
            var (count, first) = _repeats.GetValueOrDefault(k, (0, n.Timestamp));
            (count, first) = n.Timestamp - first > Descriptor.Window ? (1, n.Timestamp) : (count + 1, first);
            _repeats[k] = (count, first);
            if (_repeats.Count > 20_000)
            {
                _repeats.Clear(); // bounded; loses only weak repeat counting
            }

            if (count == 20)
            {
                yield return Ev.Finding(Descriptor, Severity.Low, 0.25, p, n.Timestamp, $"{p.ImageName} made 20 connections to {remote} within {(n.Timestamp - first).TotalSeconds:0} s.",
                    [ev], weak: true, group: "network.repeat");
            }
        }
    }
}

/// <summary>
/// Ransomware foundation (M9 will build on it): a burst of renames that change extensions, or many writes spread across
/// folders. Weak by design: backup, sync, compression and build tools do the same. Entropy is not used.
/// </summary>
public sealed class MassFileChangeRule : IBehaviourRule
{
    /// <inheritdoc />
    public BehaviourRuleDescriptor Descriptor { get; } = new(
        "file.mass-change", 1, "Burst of file changes",
        "In 60 s one process renamed 50+ files to a different extension, or wrote 500+ files across 10+ folders.",
        "impact.files", Severity.Low, [EventAction.FileWrite, EventAction.FileRename, EventAction.FileDelete],
        "File events attributed to one instance in a 60 s window (writes are sampled by the sensor at 1/file/s).", TimeSpan.FromSeconds(60),
        "Fixed 0.30, weak (supporting evidence for multi-stage and later ransomware analysis only).",
        "Backup, sync (OneDrive), archivers, photo tools, build systems and indexers.",
        ["ransomware-foundation", "normal-execution"]);

    /// <inheritdoc />
    public IEnumerable<BehaviourFinding> Evaluate(RuleTrigger trigger, RuleContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (trigger is not EventTrigger { Event: FileEvent f, Process: var p } || context.Activity(p.Key) is not { } w)
        {
            yield break;
        }

        // Fire once per threshold crossing (exact equality), not on every later event.
        var renames = f.Action == EventAction.FileRename && w.ExtensionChanges == 50;
        var writes = f.Action == EventAction.FileWrite && w.Writes == 500 && w.Directories >= 10;
        if (renames || writes)
        {
            yield return Ev.Finding(Descriptor, Severity.Low, 0.30, p, f.Timestamp,
                renames ? $"{p.ImageName} renamed 50 files to a different extension within 60 s." : $"{p.ImageName} wrote 500 files across {w.Directories} folders within 60 s.",
                [Ev.Event(f.EventId, EvidenceNature.Observed, f.Timestamp, "Threshold-crossing event"), Ev.Process(p, EvidenceNature.Correlated, "Window counts attributed by PID and time")], weak: true);
        }
    }
}

/// <summary>The built-in behavioural rule set.</summary>
public static class BuiltInBehaviourRules
{
    /// <summary>Creates fresh instances (some rules keep bounded state).</summary>
    public static IReadOnlyList<IBehaviourRule> Create() =>
    [
        new FlaggedImageExecutionRule(), new UserWritableExecutionRule(), new SuspiciousAncestryRule(), new FlaggedModuleLoadRule(),
        new ScriptContextRule(), new RegistryPersistenceRule(), new ProcessNetworkRule(), new MassFileChangeRule(),
    ];
}