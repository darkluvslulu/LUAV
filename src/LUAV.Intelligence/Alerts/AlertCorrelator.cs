using LUAV.Domain.Detection;
using LUAV.Domain.Intelligence;
using LUAV.Intelligence.Assessment;
using LUAV.Intelligence.Graph;

namespace LUAV.Intelligence.Alerts;

/// <summary>An alert revision ready to persist, with every record its evidence refers to.</summary>
public sealed record AlertChange(IntelAlert Alert, IReadOnlyList<StoredEvent> Events, IReadOnlyList<ProcessRecord> Processes, AlertHistoryEntry History);

/// <summary>One incident: the findings about a process and its observed descendants.</summary>
internal sealed class Incident(string key)
{
    public string Key { get; } = key;

    public List<BehaviourFinding> Findings { get; } = [];

    public HashSet<string> Processes { get; } = new(StringComparer.Ordinal);

    public IntelAlert? Alert { get; set; }

    public int ChainGroups { get; set; }

    public bool Closed => Alert?.Status is AlertStatus.Resolved or AlertStatus.Dismissed;
}

/// <summary>
/// Groups findings into incidents (a process plus findings on its observed descendants), refuses duplicate findings,
/// applies the multi-stage rule, and turns incidents into alert revisions. Weak findings never alert on their own;
/// they wait in the incident until a non-weak finding arrives or the multi-stage rule combines them.
/// </summary>
internal sealed class AlertCorrelator(string engineVersion, int maxIncidents = 5_000, int maxFindingsPerIncident = 200)
{
    /// <summary>Multi-stage rule identity.</summary>
    public const string ChainRuleId = "chain.multi-stage";

    private readonly Dictionary<string, Incident> _incidents = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _incidentOfProcess = new(StringComparer.Ordinal);
    private readonly LinkedList<string> _incidentOrder = new();
    private readonly HashSet<string> _fingerprints = new(StringComparer.Ordinal);
    private readonly Queue<string> _fingerprintOrder = new();

    public long DuplicateFindings { get; private set; }

    public IEnumerable<IntelAlert> OpenAlerts => _incidents.Values.Where(i => i.Alert is { } a && !i.Closed).Select(i => i.Alert!);

    public IReadOnlyList<BehaviourFinding> FindingsFor(string processKey) =>
        _incidentOfProcess.TryGetValue(processKey, out var k) && _incidents.TryGetValue(k, out var inc)
            ? inc.Findings.Where(f => f.SubjectProcess == processKey).ToList()
            : [];

    /// <summary>Adds findings; returns the incidents whose alert must be created or revised.</summary>
    public List<Incident> Add(IEnumerable<BehaviourFinding> findings, ProcessGraph graph)
    {
        var touched = new List<Incident>();
        foreach (var f in findings)
        {
            if (!Remember(f.Fingerprint))
            {
                DuplicateFindings++;
                continue;
            }

            var incident = IncidentFor(f.SubjectProcess, graph);
            if (incident.Findings.Count >= maxFindingsPerIncident)
            {
                continue;
            }

            incident.Findings.Add(f);
            incident.Processes.Add(f.SubjectProcess);
            _incidentOfProcess[f.SubjectProcess] = incident.Key;
            if (!touched.Contains(incident))
            {
                touched.Add(incident);
            }
        }

        foreach (var i in touched)
        {
            Chain(i);
        }

        return [.. touched.Where(i => i.Alert is not null || i.Findings.Any(f => !f.Weak))];
    }

    /// <summary>Builds the next revision of an incident's alert.</summary>
    public IntelAlert Revise(Incident incident, RiskAssessment assessment, ProcessGraph graph, DateTimeOffset now, out string change)
    {
        var findings = incident.Findings;
        var top = findings.Where(f => !f.Weak && f.RuleId != ChainRuleId).OrderByDescending(f => f.Severity).ThenByDescending(f => f.Confidence.Value).FirstOrDefault()
            ?? findings.First(f => f.RuleId == ChainRuleId || !f.Weak);
        var chain = findings.Any(f => f.RuleId == ChainRuleId);
        var subject = graph.Get(top.SubjectProcess);
        var title = chain ? $"Multi-stage suspicious activity: {subject?.ImageName ?? top.SubjectProcess}" : $"{RuleTitle(top)}: {subject?.ImageName ?? top.SubjectProcess}";
        var description = string.Join(" ", findings.Where(f => !f.Weak || chain).OrderBy(f => f.ObservedAt).Select(f => f.Explanation).Distinct(StringComparer.Ordinal).Take(8));
        var files = findings.SelectMany(f => f.Evidence).Where(e => e.Kind == IntelEvidenceKind.Inspection).Select(e => e.Id).Distinct(StringComparer.Ordinal).ToList();
        var network = incident.Processes.Select(graph.Get).OfType<ProcessInstance>().SelectMany(p => p.Remotes).Distinct(StringComparer.Ordinal).Take(50).ToList();
        var previous = incident.Alert;
        change = previous is null ? "created" : "evidence-added";
        var alert = new IntelAlert(
            previous?.Id ?? Guid.CreateVersion7(now),
            incident.Key,
            title.Length <= 200 ? title : title[..199] + "…",
            description.Length <= 4000 ? description : description[..3999] + "…",
            previous?.Status ?? AlertStatus.New,
            findings.Min(f => f.ObservedAt),
            findings.Max(f => f.ObservedAt),
            assessment,
            [.. incident.Processes.Order(StringComparer.Ordinal)],
            files,
            network,
            [.. findings],
            (previous?.Revision ?? 0) + 1,
            engineVersion);
        incident.Alert = alert;
        return alert;
    }

    /// <summary>The incident an alert belongs to, when still held.</summary>
    public Incident? IncidentOf(IntelAlert alert) => _incidents.GetValueOrDefault(alert.IncidentKey);

    /// <summary>Re-points an incident at a stored alert after a status change.</summary>
    public void ApplyStatus(IntelAlert alert)
    {
        if (_incidents.TryGetValue(alert.IncidentKey, out var i) && i.Alert?.Id == alert.Id)
        {
            i.Alert = alert;
        }
    }

    private void Chain(Incident i)
    {
        var groups = i.Findings.Where(f => f.RuleId != ChainRuleId).GroupBy(f => f.IndependenceGroup, StringComparer.Ordinal).ToList();
        var strongGroups = groups.Count(g => g.Any(f => !f.Weak));
        var qualifies = groups.Count >= 3 || (groups.Count >= 2 && strongGroups >= 1);
        if (!qualifies || groups.Count <= i.ChainGroups)
        {
            return;
        }

        i.ChainGroups = groups.Count;
        var parts = groups.Select(g => g.OrderByDescending(f => f.Confidence.Value).First()).ToList();
        var evidence = parts.Select(p => p.Evidence[0] with { Nature = EvidenceNature.Conclusion, Note = $"From {p.RuleId}: {p.Evidence[0].Note}" }).ToList();
        var last = parts.MaxBy(p => p.ObservedAt)!;
        var finding = new BehaviourFinding(ChainRuleId, 1, RiskAssessor.ChainCategory, strongGroups >= 2 ? Severity.High : Severity.Medium,
            Confidence.Create(Math.Min(0.30 + (0.10 * groups.Count), 0.80)).Value, last.SubjectProcess, last.ObservedAt,
            $"{groups.Count} independent indicators in one process tree ({string.Join(", ", groups.Select(g => g.Key))}); {strongGroups} not weak.",
            evidence, Weak: false, RiskAssessor.ChainCategory);
        if (Remember(finding.Fingerprint))
        {
            i.Findings.Add(finding);
        }
    }

    private Incident IncidentFor(string processKey, ProcessGraph graph)
    {
        var candidates = new List<string> { processKey };
        candidates.AddRange(graph.Ancestors(processKey, 16).Select(a => a.Key));
        foreach (var c in candidates)
        {
            if (_incidentOfProcess.TryGetValue(c, out var key) && _incidents.TryGetValue(key, out var existing) && !existing.Closed)
            {
                return existing;
            }
        }

        // A closed alert's processes start a new incident (the closed alert is history, not reopened silently).
        var newKey = _incidents.ContainsKey(processKey) ? $"{processKey}/{Guid.CreateVersion7():N}" : processKey;
        var incident = new Incident(newKey);
        _incidents[newKey] = incident;
        _incidentOrder.AddLast(newKey);
        var guard = _incidentOrder.Count;
        while (_incidents.Count > maxIncidents && guard-- > 0 && _incidentOrder.First is { } oldest)
        {
            _incidentOrder.RemoveFirst();
            if (_incidents.TryGetValue(oldest.Value, out var old) && old.Alert is not null && !old.Closed)
            {
                _incidentOrder.AddLast(oldest.Value); // open alerts are kept
                continue;
            }

            if (old is not null)
            {
                foreach (var p in old.Processes)
                {
                    _incidentOfProcess.Remove(p);
                }
            }

            _incidents.Remove(oldest.Value);
        }

        return incident;
    }

    private bool Remember(string fingerprint)
    {
        if (!_fingerprints.Add(fingerprint))
        {
            return false;
        }

        _fingerprintOrder.Enqueue(fingerprint);
        if (_fingerprintOrder.Count > 200_000)
        {
            _fingerprints.Remove(_fingerprintOrder.Dequeue());
        }

        return true;
    }

    private static string RuleTitle(BehaviourFinding f) => f.RuleId switch
    {
        "execution.flagged-image" => "Flagged program executed",
        "lineage.unusual-parent" => "Unusual process ancestry",
        "module.flagged-load" => "Flagged module loaded",
        "script.unusual-context" => "Suspicious script execution",
        "registry.persistence" => "Autostart location changed",
        "network.process-correlation" => "Network activity from a flagged process",
        _ => f.RuleId,
    };
}