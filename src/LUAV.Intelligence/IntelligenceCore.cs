using System.Diagnostics;

using LUAV.Domain.Inspection;
using LUAV.Domain.Intelligence;
using LUAV.Domain.Telemetry;
using LUAV.Intelligence.Alerts;
using LUAV.Intelligence.Assessment;
using LUAV.Intelligence.Correlation;
using LUAV.Intelligence.Graph;
using LUAV.Intelligence.Ingestion;
using LUAV.Intelligence.Rules;
using LUAV.Sensor.Contracts;

namespace LUAV.Intelligence;

/// <summary>Limits and windows for the intelligence engine.</summary>
public sealed record IntelligenceOptions
{
    /// <summary>Reordering and duplicate detection.</summary>
    public SequencerOptions Sequencer { get; init; } = new();

    /// <summary>Most process instances held (exited ones are evicted first; instances in alerts are pinned).</summary>
    public int MaxProcesses { get; init; } = 50_000;

    /// <summary>Most recent events kept in memory for timelines and evidence.</summary>
    public int MaxRecentEvents { get; init; } = 50_000;

    /// <summary>Most events stored with one alert revision.</summary>
    public int MaxEventsPerAlert { get; init; } = 1_000;

    /// <summary>Most file inspections waiting at once; further requests are counted and skipped.</summary>
    public int MaxPendingInspections { get; init; } = 256;

    /// <summary>Ingestion queue capacity in the hosted engine.</summary>
    public int QueueCapacity { get; init; } = 16_384;
}

/// <summary>What one processing step produced for the host to act on.</summary>
public sealed record CoreOutput(IReadOnlyList<AlertChange> Alerts, IReadOnlyList<TelemetryGap> Gaps, IReadOnlyList<string> InspectionRequests, int Processed);

/// <summary>
/// The intelligence engine's single-threaded core: sequencing, the process graph, file and network correlation,
/// behavioural rules, assessment and alert revisions. Deterministic for a given input and clock, which is how the tests
/// and Foundry scenarios exercise it. The hosted <see cref="IntelligenceEngine"/> feeds it from a bounded queue.
/// </summary>
public sealed class IntelligenceCore
{
    /// <summary>Source id used for the engine's own telemetry records (for example its queue drops).</summary>
    public const string SourceId = "luav-intelligence";

    /// <summary>Engine identity stored with every alert.</summary>
    public const string EngineVersion = "luav-intel/1";

    private readonly IntelligenceOptions _options;
    private readonly IReadOnlyList<IBehaviourRule> _rules;
    private readonly EventSequencer _sequencer;
    private readonly AlertCorrelator _alerts;
    private readonly Dictionary<Guid, StoredEvent> _recent = [];
    private readonly Queue<Guid> _recentOrder = new();
    private readonly Dictionary<string, FileActivityWindow> _activity = new(StringComparer.Ordinal);
    private readonly HashSet<string> _pendingInspections = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _inspectionRequested = new(StringComparer.OrdinalIgnoreCase);
    private readonly RuleContext _context;

    /// <summary>Creates a core with the given rules (default: the built-in set).</summary>
    public IntelligenceCore(IntelligenceOptions? options = null, IReadOnlyList<IBehaviourRule>? rules = null, INetworkIndicators? indicators = null)
    {
        _options = options ?? new IntelligenceOptions();
        _rules = rules ?? BuiltInBehaviourRules.Create();
        _sequencer = new EventSequencer(_options.Sequencer);
        Graph = new ProcessGraph(_options.MaxProcesses);
        _alerts = new AlertCorrelator(EngineVersion);
        _context = new RuleContext(Graph, Files, k => _activity.GetValueOrDefault(k), _alerts.FindingsFor, indicators, k => Graph.Get(k)?.StartEvent);
    }

    /// <summary>Process instances.</summary>
    public ProcessGraph Graph { get; }

    /// <summary>File telemetry joined with inspections.</summary>
    public FileIntelligence Files { get; } = new();

    /// <summary>Telemetry completeness records.</summary>
    public TelemetryLedger Ledger { get; } = new();

    /// <summary>The rules in evaluation order.</summary>
    public IReadOnlyList<IBehaviourRule> Rules => _rules;

    /// <summary>Counters for health, Foundry and benchmarks.</summary>
    public IntelligenceCounters Counters { get; } = new();

    /// <summary>Alerts not resolved or dismissed.</summary>
    public IEnumerable<IntelAlert> OpenAlerts => _alerts.OpenAlerts;

    /// <summary>Events held for reordering.</summary>
    public int Buffered => _sequencer.Buffered;

    /// <summary>Accepts an event (false for a duplicate). It is processed when the reorder window lets it go.</summary>
    public bool Ingest(SensorEvent e, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(e);
        Counters.Ingested++;
        Ledger.Observe(e);
        var accepted = _sequencer.Accept(e, now);
        if (!accepted)
        {
            Counters.Duplicates++;
        }

        return accepted;
    }

    /// <summary>Records events the host could not queue (the engine's own backpressure).</summary>
    public void RecordQueueDrops(long count, DateTimeOffset now)
    {
        if (count > 0)
        {
            Ledger.Record([new TelemetryGap(Guid.CreateVersion7(now), SourceId, "intel-queue-drop", now, count, $"{count} event(s) not processed: the intelligence queue was full.")]);
        }
    }

    /// <summary>Feeds sensor health so loss and outages are reflected in completeness.</summary>
    public void ApplyHealth(IEnumerable<SensorHealthReport> reports, DateTimeOffset now) => Ledger.RecordHealth(reports, now);

    /// <summary>Processes every event whose reorder window has passed (all of them when <paramref name="flush"/>).</summary>
    public CoreOutput Tick(DateTimeOffset now, bool flush = false)
    {
        var started = Stopwatch.GetTimestamp();
        var released = _sequencer.Release(now, flush);
        Ledger.Record(_sequencer.TakeGaps());
        var requests = new List<string>();
        var changes = new List<AlertChange>();
        foreach (var s in released)
        {
            // Correlate per event so later rules in the same batch see earlier findings (order-independent of batch size).
            changes.AddRange(Correlate(Process(s, requests), now));
        }

        Counters.Processed += released.Count;
        Counters.Late = _sequencer.Late;
        if (released.Count > 0)
        {
            Counters.RecordLatency(Stopwatch.GetElapsedTime(started).TotalMicroseconds / released.Count);
        }

        changes.AddRange(ReassessForLoss(now, changes));
        return new CoreOutput(changes, Ledger.TakeNew(), requests, released.Count);
    }

    /// <summary>Applies a finished M5 inspection of <paramref name="path"/> and evaluates rules that depend on it.</summary>
    public CoreOutput ApplyInspection(string path, InspectionResult result, DateTimeOffset startedAt, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(result);
        _pendingInspections.Remove(path);
        Files.ApplyInspection(path, result, startedAt);
        Counters.Inspections++;
        var recent = now - TimeSpan.FromMinutes(10);
        var images = Graph.History(path).Where(p => p.Exited is null || p.Exited >= recent).ToList();
        if (Files.Get(path)?.ValidInspection is { File: { } facts })
        {
            foreach (var p in images)
            {
                p.ImageSha256 = facts.Sha256;
            }
        }

        var loaders = Graph.ModuleUsers(path, recent).ToList();
        var trigger = new InspectionTrigger(path, result, images, loaders, now);
        var findings = _rules.SelectMany(r => Run(r, trigger)).ToList();
        var changes = Correlate(findings, now);
        return new CoreOutput(changes, Ledger.TakeNew(), [], 0);
    }

    /// <summary>Applies an alert status stored elsewhere (analyst action).</summary>
    public void ApplyStatus(IntelAlert alert) => _alerts.ApplyStatus(alert);

    /// <summary>The in-memory copy of a recent event, or null once it has aged out.</summary>
    public StoredEvent? RecentEvent(Guid id) => _recent.GetValueOrDefault(id);

    private List<BehaviourFinding> Process(SequencedEvent s, List<string> requests)
    {
        var e = s.Event;
        var process = e is ProcessEvent pe
            ? Graph.ApplyProcessEvent(pe)
            : Graph.Attribute(e.Process?.ProcessId ?? -1, e.Timestamp);
        Graph.Note(process, e);
        Remember(e, s.Late, process.Key);
        switch (e)
        {
            case FileEvent f:
                Files.Apply(f, process.Key);
                if (!_activity.TryGetValue(process.Key, out var w))
                {
                    if (_activity.Count > 10_000)
                    {
                        _activity.Clear(); // bounded: only weak mass-change evidence is lost
                    }

                    _activity[process.Key] = w = new FileActivityWindow(TimeSpan.FromSeconds(60));
                }

                w.Add(f);
                break;
            case ProcessEvent { Action: EventAction.ProcessStart, ImagePath: { } image }:
                RequestInspection(image, requests, e.Timestamp);
                break;
            case ImageLoadEvent i when !Ev.Installed(i.Path) || Ev.UserWritable(i.Path):
                RequestInspection(i.Path, requests, e.Timestamp);
                break;
        }

        var trigger = new EventTrigger(e, s.Late, process);
        return [.. _rules.SelectMany(r => Run(r, trigger))];
    }

    private List<BehaviourFinding> Run(IBehaviourRule rule, RuleTrigger trigger)
    {
        try
        {
            var found = rule.Evaluate(trigger, _context).ToList();
            Counters.Findings += found.Count;
            return found;
        }
#pragma warning disable CA1031 // A failing rule is counted and reported; it must not stop the other rules.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            Counters.RuleFailures++;
            Ledger.Record([new TelemetryGap(Guid.CreateVersion7(trigger.At), SourceId, "rule-failure", trigger.At, 1, $"{rule.Descriptor.Id} failed: {ex.GetType().Name}: {ex.Message}")]);
            return [];
        }
    }

    private void RequestInspection(string path, List<string> requests, DateTimeOffset at)
    {
        if (!Path.IsPathFullyQualified(path) || Files.Get(path)?.ValidInspection is not null || _pendingInspections.Contains(path))
        {
            return;
        }

        // An unchanged file inspected recently is not inspected again; a changed one is (ValidInspection is null).
        if (_inspectionRequested.TryGetValue(path, out var last) && at - last < TimeSpan.FromSeconds(5))
        {
            return;
        }

        if (_pendingInspections.Count >= _options.MaxPendingInspections)
        {
            Counters.InspectionsSkipped++;
            return;
        }

        _pendingInspections.Add(path);
        _inspectionRequested[path] = at;
        if (_inspectionRequested.Count > 50_000)
        {
            _inspectionRequested.Clear();
        }

        requests.Add(path);
    }

    private void Remember(SensorEvent e, bool late, string processKey)
    {
        var stored = ToStored(e, late, processKey);
        _recent[e.EventId] = stored;
        _recentOrder.Enqueue(e.EventId);
        while (_recentOrder.Count > _options.MaxRecentEvents)
        {
            _recent.Remove(_recentOrder.Dequeue());
        }
    }

    private List<AlertChange> Correlate(List<BehaviourFinding> findings, DateTimeOffset now)
    {
        var changes = new List<AlertChange>();
        if (findings.Count == 0)
        {
            return changes;
        }

        var before = _alerts.DuplicateFindings;
        foreach (var incident in _alerts.Add(findings, Graph))
        {
            changes.Add(Build(incident, now, change: null));
        }

        Counters.DuplicateFindings += _alerts.DuplicateFindings - before;
        return changes;
    }

    private AlertChange Build(Incident incident, DateTimeOffset now, string? change)
    {
        var from = incident.Findings.Min(f => f.ObservedAt);
        var to = incident.Findings.Max(f => f.ObservedAt);
        var (completeness, reasons) = Ledger.Assess(RiskAssessor.KindsFor(incident.Findings), from, to);
        var subjects = incident.Processes.Select(Graph.Get).OfType<ProcessInstance>().ToList();
        var primary = subjects.FirstOrDefault(p => p.Key == incident.Key) ?? subjects.FirstOrDefault();
        var signature = primary?.ImagePath is { } img ? Files.Get(img)?.ValidInspection?.Signature : null;
        var assessment = RiskAssessor.Assess(incident.Findings, completeness, reasons, signature, subjects.Any(p => p.IdentityUncertain));
        var alert = _alerts.Revise(incident, assessment, Graph, now, out var defaultChange);
        foreach (var p in subjects)
        {
            Graph.Pin(p.Key);
        }

        // Every record the evidence refers to travels with the revision, so references resolve once stored.
        var eventIds = new List<Guid>();
        foreach (var e in incident.Findings.SelectMany(f => f.Evidence).Where(e => e.Kind == IntelEvidenceKind.Event))
        {
            if (Guid.TryParse(e.Id, out var id))
            {
                eventIds.Add(id);
            }
        }

        foreach (var p in subjects)
        {
            eventIds.AddRange(p.RecentEvents);
        }

        var events = eventIds.Distinct().Select(id => _recent.GetValueOrDefault(id)).OfType<StoredEvent>().Take(_options.MaxEventsPerAlert).ToList();
        var processKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in subjects)
        {
            processKeys.Add(p.Key);
            foreach (var a in Graph.Ancestors(p.Key, 8))
            {
                processKeys.Add(a.Key);
            }
        }

        foreach (var e in incident.Findings.SelectMany(f => f.Evidence).Where(e => e.Kind == IntelEvidenceKind.Process))
        {
            processKeys.Add(e.Id);
        }

        foreach (var e in events.Where(e => e.ProcessKey is not null))
        {
            processKeys.Add(e.ProcessKey!);
        }

        var processes = processKeys.Select(Graph.Get).OfType<ProcessInstance>().Select(p => p.ToRecord()).ToList();
        Counters.AlertRevisions++;
        var c = change ?? defaultChange;
        return new AlertChange(alert, events, processes,
            new AlertHistoryEntry(alert.Id, alert.Revision, now, "engine", c, $"{alert.Findings.Count} finding(s); {alert.Assessment.Severity}/{alert.Assessment.Confidence}; telemetry {alert.Assessment.Completeness}."));
    }

    private List<AlertChange> ReassessForLoss(DateTimeOffset now, List<AlertChange> alreadyRevised)
    {
        // An open alert whose window now shows loss is revised so it does not keep claiming complete telemetry.
        var revised = new List<AlertChange>();
        foreach (var alert in OpenAlerts.ToList())
        {
            if (alert.Assessment.Completeness != TelemetryCompleteness.Complete || alreadyRevised.Any(c => c.Alert.Id == alert.Id))
            {
                continue;
            }

            var (completeness, _) = Ledger.Assess(RiskAssessor.KindsFor(alert.Findings), alert.FirstObserved, alert.LastObserved);
            if (completeness != TelemetryCompleteness.Complete && _alerts.IncidentOf(alert) is { } incident)
            {
                revised.Add(Build(incident, now, "telemetry-degraded"));
            }
        }

        return revised;
    }

    private static StoredEvent ToStored(SensorEvent e, bool late, string processKey)
    {
        static string Clip(string? s, int n) => s is null ? string.Empty : s.Length <= n ? s : s[..n];
        var (subject, detail) = e switch
        {
            ProcessEvent p => (Clip(p.ImagePath ?? $"pid {p.Process?.ProcessId}", 1024), p.CommandLine is null ? null : Clip(p.CommandLine, 4096)),
            FileEvent f => (Clip(f.Path, 1024), f.NewPath is null ? null : "→ " + Clip(f.NewPath, 1024)),
            RegistryEvent r => (Clip(r.KeyPath, 1024), (r.ValueName is null ? null : "value " + Clip(r.ValueName, 256)) + (r.KeyPathComplete ? null : " (partial key path)")),
            NetworkEvent n => ($"{n.Transport} {n.Remote}", $"local {n.Local}"),
            ImageLoadEvent i => (Clip(i.Path, 1024), null),
            _ => (e.Action.ToString(), null),
        };
        return new StoredEvent(e.EventId, e.SourceId, e.Sequence, e.Action.ToString(), e.Timestamp, e.ReceivedAt, late, processKey, e.Process?.ProcessId, subject, detail);
    }
}

/// <summary>Engine counters (single writer: the processing loop).</summary>
public sealed class IntelligenceCounters
{
    private double _latencySum;
    private long _latencyN;

    /// <summary>Events offered to the core.</summary>
    public long Ingested { get; internal set; }

    /// <summary>Events processed after sequencing.</summary>
    public long Processed { get; internal set; }

    /// <summary>Duplicate events refused.</summary>
    public long Duplicates { get; internal set; }

    /// <summary>Events released after later ones.</summary>
    public long Late { get; internal set; }

    /// <summary>Rule findings produced (before duplicate control).</summary>
    public long Findings { get; internal set; }

    /// <summary>Findings refused as duplicates.</summary>
    public long DuplicateFindings { get; internal set; }

    /// <summary>Rule evaluations that threw.</summary>
    public long RuleFailures { get; internal set; }

    /// <summary>Inspections applied.</summary>
    public long Inspections { get; internal set; }

    /// <summary>Inspection requests skipped because too many were pending.</summary>
    public long InspectionsSkipped { get; internal set; }

    /// <summary>Alert revisions produced.</summary>
    public long AlertRevisions { get; internal set; }

    /// <summary>Mean processing time per event in microseconds (sequencing release to rules done).</summary>
    public double MeanMicrosPerEvent => _latencyN == 0 ? 0 : _latencySum / _latencyN;

    internal void RecordLatency(double micros)
    {
        _latencySum += micros;
        _latencyN++;
    }
}