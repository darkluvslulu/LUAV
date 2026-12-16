using LUAV.Core.Persistence;
using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;
using LUAV.Domain.Intelligence;
using LUAV.Domain.Telemetry;
using LUAV.Intelligence;
using LUAV.Intelligence.Assessment;
using LUAV.Intelligence.Graph;
using LUAV.Intelligence.Ingestion;
using LUAV.Storage.Sqlite;
using LUAV.Tests.Unit.Fixtures;

namespace LUAV.Tests.Unit;

/// <summary>The deterministic M6 scenarios (also run by Foundry). Each scenario is its own test case.</summary>
[Trait("Category", "Integration")]
public sealed class IntelligenceScenarioTests
{
    private static readonly Lazy<Task<IReadOnlyList<ScenarioResult>>> Results = new(async () =>
    {
        var s = new IntelScenarios();
        var results = await s.RunAllAsync(CancellationToken.None);
        s.Dispose();
        return results;
    });

    public static TheoryData<string> Names() =>
    [
        "normal-execution", "A-dropped-execution", "B-ancestry", "C-module-load", "E-registry", "F-network", "out-of-order", "duplicates",
        "missing-events", "pid-reuse", "process-termination", "sensor-restart", "buffer-loss", "incomplete-lineage", "duplicate-alert-prevention",
        "D-script", "G-multi-stage", "ransomware-foundation", "evidence-persistence", "timeline-reconstruction",
    ];

    [Theory]
    [MemberData(nameof(Names))]
    public async Task Scenario_produces_exactly_the_expected_findings(string name)
    {
        var r = Assert.Single(await Results.Value, x => x.Name == name);
        Assert.True(r.Passed, $"{name}: expected [{string.Join(", ", r.Expected)}], actual [{string.Join(", ", r.Actual)}]. {r.Detail}");
    }
}

[Trait("Category", "Unit")]
public sealed class EventSequencerTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 16, 9, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Releases_in_source_time_order_after_the_window_and_flags_late_arrivals()
    {
        var s = new EventSequencer(new SequencerOptions { ReorderWindow = TimeSpan.FromSeconds(2) });
        var f = new EventFactory(T0);
        var a = f.Start(1, 1, @"C:\a.exe");
        var b = f.Wait(1).Start(2, 2, @"C:\b.exe");
        s.Accept(b, T0);
        s.Accept(a, T0);
        Assert.Empty(s.Release(T0.AddSeconds(1)));
        var first = s.Release(T0.AddSeconds(3));
        Assert.Equal([a.EventId, b.EventId], first.Select(x => x.Event.EventId));

        var late = f.Start(3, 3, @"C:\c.exe") with { Timestamp = T0.AddSeconds(-5) };
        s.Accept(late, T0.AddSeconds(4));
        var released = Assert.Single(s.Release(T0.AddSeconds(7)));
        Assert.True(released.Late);
        Assert.Contains(s.TakeGaps(), g => g.Kind == "late");
    }

    [Fact]
    public void Duplicates_by_id_and_by_fingerprint_are_refused_and_recorded()
    {
        var s = new EventSequencer(new SequencerOptions());
        var e = new EventFactory(T0).Start(1, 1, @"C:\a.exe");
        Assert.True(s.Accept(e, T0));
        Assert.False(s.Accept(e, T0));
        Assert.False(s.Accept(e with { EventId = Guid.NewGuid(), SourceId = "other", Sequence = 9 }, T0));
        Assert.Equal(2, s.Duplicates);
        Assert.Equal(2, s.TakeGaps().Count(g => g.Kind == "duplicate"));
    }

    [Fact]
    public void Buffer_is_bounded_and_forced_releases_are_counted()
    {
        var s = new EventSequencer(new SequencerOptions { MaxBuffered = 16 });
        var f = new EventFactory(T0);
        for (var i = 0; i < 40; i++)
        {
            s.Accept(f.Wait(0.001).File(1, EventAction.FileWrite, $@"C:\f{i}"), T0);
        }

        var out1 = s.Release(T0);
        Assert.Equal(24, out1.Count);
        Assert.Equal(16, s.Buffered);
        Assert.Equal(24, s.ForcedReleases);
    }
}

[Trait("Category", "Unit")]
public sealed class ProcessGraphTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 16, 9, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Activity_before_any_observed_start_creates_an_uncertain_instance_not_a_guess()
    {
        var g = new ProcessGraph();
        var n = g.Attribute(4242, T0);
        Assert.True(n.IdentityUncertain);
        Assert.StartsWith("4242?", n.Key, StringComparison.Ordinal);
        Assert.Same(n, g.Attribute(4242, T0.AddSeconds(5)));
    }

    [Fact]
    public void Queries_return_ancestors_descendants_siblings_and_history()
    {
        var g = new ProcessGraph();
        var f = new EventFactory(T0);
        g.ApplyProcessEvent(f.Start(1, 1, @"C:\root.exe"));
        g.ApplyProcessEvent(f.Wait(1).Start(2, 2, @"C:\mid.exe", 1, 1));
        g.ApplyProcessEvent(f.Wait(1).Start(3, 3, @"C:\leaf.exe", 2, 2));
        g.ApplyProcessEvent(f.Wait(1).Start(4, 4, @"C:\leaf.exe", 2, 2));
        Assert.Equal(["2#2", "1#1"], g.Ancestors("3#3").Select(a => a.Key));
        Assert.Equal(["2#2", "3#3", "4#4"], g.Descendants("1#1").Select(a => a.Key));
        Assert.Equal(["4#4"], g.Siblings("3#3").Select(a => a.Key));
        Assert.Equal(2, g.History(@"C:\leaf.exe").Count);
    }

    [Fact]
    public void Exited_instances_are_evicted_first_and_pinned_ones_are_kept()
    {
        var g = new ProcessGraph(maxInstances: 3);
        var f = new EventFactory(T0);
        g.ApplyProcessEvent(f.Start(1, 1, @"C:\a.exe"));
        g.Pin("1#1");
        g.ApplyProcessEvent(f.Wait(1).Stop(1, 1));
        for (var i = 2; i < 8; i++)
        {
            g.ApplyProcessEvent(f.Wait(1).Start(i, (ulong)i, @"C:\b.exe"));
            g.ApplyProcessEvent(f.Wait(1).Stop(i, (ulong)i));
        }

        Assert.True(g.Count <= 3 + 1);
        Assert.NotNull(g.Get("1#1"));
        Assert.True(g.Evicted > 0);
    }
}

[Trait("Category", "Unit")]
public sealed class RiskAssessorTests
{
    private static BehaviourFinding F(string group, double c, bool weak = false, Severity s = Severity.Medium, string category = "lineage") =>
        new("r." + group, 1, category, s, Confidence.Create(c).Value, "1#1", DateTimeOffset.UnixEpoch, "x", [IntelEvidence.Create(IntelEvidenceKind.Process, "1#1", EvidenceNature.Observed, null, "n").Value], weak, group);

    [Fact]
    public void Same_group_counts_once_and_independent_groups_combine()
    {
        var one = RiskAssessor.Assess([F("a", 0.5), F("a", 0.5)], TelemetryCompleteness.Complete, [], null, false);
        var two = RiskAssessor.Assess([F("a", 0.5), F("b", 0.5)], TelemetryCompleteness.Complete, [], null, false);
        Assert.Equal(0.5, one.Confidence.Value, 3);
        Assert.Equal(0.75, two.Confidence.Value, 3);
        Assert.Equal(Severity.High, two.Severity); // two independent non-weak indicators raise severity one level
    }

    [Fact]
    public void Valid_signature_lowers_weak_concerns_but_never_overrides_flagged_content()
    {
        var sig = new SignatureInfo(SignatureStatus.Valid, SignatureLocation.Embedded, "Contoso", "CA", "ab", null, true, "0x0", "ok");
        var lineage = RiskAssessor.Assess([F("a", 0.6)], TelemetryCompleteness.Complete, [], sig, false);
        var flagged = RiskAssessor.Assess([F("x", 0.85, s: Severity.High, category: "execution")], TelemetryCompleteness.Complete, [], sig, false);
        Assert.Equal(0.48, lineage.Confidence.Value, 3);
        Assert.Equal(0.85, flagged.Confidence.Value, 3);
    }

    [Fact]
    public void Missing_telemetry_is_reported_and_does_not_lower_or_raise_confidence()
    {
        var complete = RiskAssessor.Assess([F("a", 0.6)], TelemetryCompleteness.Complete, [], null, false);
        var degraded = RiskAssessor.Assess([F("a", 0.6)], TelemetryCompleteness.Degraded, [new TelemetryGap(Guid.NewGuid(), "s", "lost", DateTimeOffset.UnixEpoch, 5, "d")], null, false);
        Assert.Equal(complete.Confidence, degraded.Confidence);
        Assert.Equal(TelemetryCompleteness.Degraded, degraded.Completeness);
        Assert.Contains(degraded.Explanation, l => l.Contains("evidence may be missing", StringComparison.Ordinal));
    }

    [Fact]
    public void Confidence_is_capped_and_never_presented_as_calibrated()
    {
        var a = RiskAssessor.Assess([F("a", 0.9), F("b", 0.9), F("c", 0.9)], TelemetryCompleteness.Complete, [], null, false);
        Assert.Equal(RiskAssessor.ConfidenceCap, a.Confidence.Value, 3);
        Assert.Contains(a.Explanation, l => l.Contains("not a calibrated probability", StringComparison.Ordinal));
    }
}

[Trait("Category", "Security")]
public sealed class IntelligenceStoreTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("luav-intelstore-").FullName;
    private readonly SqliteIntelligenceStore _store;

    public IntelligenceStoreTests()
    {
        var db = new LuavDatabase(Path.Combine(_dir, "t.db"));
        Assert.True(db.InitializeAsync(CancellationToken.None).GetAwaiter().GetResult().IsSuccess);
        _store = new SqliteIntelligenceStore(db);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private static (IntelAlert Alert, StoredEvent Event) Sample(int revision = 1, AlertStatus status = AlertStatus.New, DateTimeOffset? at = null)
    {
        var t = at ?? DateTimeOffset.UtcNow;
        var ev = new StoredEvent(Guid.NewGuid(), "fixture-process", 1, "ProcessStart", t, t, false, "1#1", 1, @"C:\a.exe", null);
        var finding = new BehaviourFinding("lineage.unusual-parent", 1, "lineage", Severity.High, Confidence.Create(0.7).Value, "1#1", t, "x",
            [IntelEvidence.Create(IntelEvidenceKind.Event, ev.EventId.ToString(), EvidenceNature.Observed, t, "start").Value], false, "lineage");
        var assessment = new RiskAssessment(Severity.High, Confidence.Create(0.7).Value, 1, 1, "observed", TelemetryCompleteness.Complete, "code execution", ["x"]);
        return (new IntelAlert(Guid.NewGuid(), "1#1", "t", "d", status, t, t, assessment, ["1#1"], [], [], [finding], revision, "test"), ev);
    }

    private static ProcessRecord Proc => new("1#1", 1, null, false, @"C:\a.exe", null, null, DateTimeOffset.UtcNow, null, false, null);

    [Fact]
    public async Task Alert_round_trips_and_its_evidence_resolves()
    {
        var (alert, ev) = Sample();
        Assert.True((await _store.SaveAlertAsync(alert, [ev], [Proc], new AlertHistoryEntry(alert.Id, 1, DateTimeOffset.UtcNow, "engine", "created", "x"), Ct)).IsSuccess);
        var back = await _store.GetAlertAsync(alert.Id, Ct);
        Assert.NotNull(back);
        Assert.Equal(alert.Findings[0].Fingerprint, back.Findings[0].Fingerprint);
        Assert.Equal(0.7, back.Assessment.Confidence.Value);
        Assert.True(await _store.ResolvesAsync(back.Findings[0].Evidence[0], Ct));
        Assert.False(await _store.ResolvesAsync(IntelEvidence.Create(IntelEvidenceKind.Event, Guid.NewGuid().ToString(), EvidenceNature.Observed, null, "n").Value, Ct));
    }

    [Fact]
    public async Task Stale_revisions_and_disallowed_transitions_are_refused_with_history_kept()
    {
        var (alert, ev) = Sample();
        await _store.SaveAlertAsync(alert, [ev], [Proc], new AlertHistoryEntry(alert.Id, 1, DateTimeOffset.UtcNow, "engine", "created", "x"), Ct);
        Assert.Equal("intel.alert.stale", (await _store.SaveAlertAsync(alert, [ev], [Proc], new AlertHistoryEntry(alert.Id, 1, DateTimeOffset.UtcNow, "engine", "again", "x"), Ct)).Error!.Code);
        Assert.Equal("intel.alert.stale", (await _store.SetStatusAsync(alert.Id, 5, AlertStatus.Open, "analyst", "r", Ct)).Error!.Code);
        var open = await _store.SetStatusAsync(alert.Id, 1, AlertStatus.Investigating, "analyst", "looking", Ct);
        Assert.True(open.IsSuccess);
        Assert.Equal("intel.alert.transition", (await _store.SetStatusAsync(alert.Id, 2, AlertStatus.New, "analyst", "r", Ct)).Error!.Code);
        var history = await _store.GetHistoryAsync(alert.Id, Ct);
        Assert.Equal(["created", "status:Investigating"], history.Select(h => h.Change));
    }

    [Fact]
    public async Task Prune_keeps_open_alerts_and_their_evidence()
    {
        var old = DateTimeOffset.UtcNow.AddDays(-60);
        var (open, ev1) = Sample(at: old);
        var (closed, ev2) = Sample(status: AlertStatus.Resolved, at: old);
        foreach (var (a, e) in new[] { (open, ev1), (closed, ev2) })
        {
            await _store.SaveAlertAsync(a, [e], [Proc], new AlertHistoryEntry(a.Id, 1, old, "engine", "created", "x"), Ct);
        }

        await _store.PruneAsync(DateTimeOffset.UtcNow.AddDays(-30), Ct);
        Assert.NotNull(await _store.GetAlertAsync(open.Id, Ct));
        Assert.Null(await _store.GetAlertAsync(closed.Id, Ct));
        Assert.True(await _store.ResolvesAsync(open.Findings[0].Evidence[0], Ct));
        Assert.False(await _store.ResolvesAsync(closed.Findings[0].Evidence[0], Ct));
    }

    [Fact]
    public async Task Timeline_filters_are_parameterised_not_concatenated()
    {
        var hostile = "x' OR 1=1; DROP TABLE intel_alerts; --";
        var t = await _store.GetTimelineAsync(new TimelineQuery(TimelineScope.Process, hostile), Ct);
        Assert.Empty(t);
        Assert.Empty(await _store.GetAlertsAsync(10, Ct)); // table still there and queryable
    }
}

[Trait("Category", "Unit")]
public sealed class IntelligenceEngineTests
{
    [Fact]
    public async Task Shutdown_processes_what_was_accepted()
    {
        var core = new IntelligenceCore();
        using var engine = new IntelligenceEngine(core, null, null, null);
        var f = new EventFactory(DateTimeOffset.UtcNow);
        Assert.True(engine.Offer(f.Start(1, 1, @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE")));
        Assert.True(engine.Offer(f.Wait(0.1).Start(2, 2, @"C:\Windows\System32\cmd.exe", 1, 1)));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        await engine.RunAsync(cts.Token);
        Assert.Equal(2, core.Counters.Processed);
        Assert.Single(core.OpenAlerts);
        Assert.Equal(LUAV.Domain.Health.HealthStatus.Unavailable, engine.CheckHealth(DateTimeOffset.UtcNow).Single().Status); // stopped is not healthy
    }

    [Fact]
    public void A_throwing_rule_is_counted_and_does_not_stop_the_others()
    {
        var core = new IntelligenceCore(rules: [new ThrowingRule(), .. LUAV.Intelligence.Rules.BuiltInBehaviourRules.Create()]);
        var f = new EventFactory(DateTimeOffset.UtcNow);
        core.Ingest(f.Start(1, 1, @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"), f.Clock);
        core.Ingest(f.Wait(0.1).Start(2, 2, @"C:\Windows\System32\cmd.exe", 1, 1), f.Clock);
        var output = core.Tick(f.Clock, flush: true);
        Assert.Equal(2, core.Counters.RuleFailures);
        Assert.Single(output.Alerts);
        Assert.Contains(output.Gaps, g => g.Kind == "rule-failure");
    }

    private sealed class ThrowingRule : LUAV.Intelligence.Rules.IBehaviourRule
    {
        public LUAV.Intelligence.Rules.BehaviourRuleDescriptor Descriptor { get; } = new("test.throws", 1, "t", "t", "test", Severity.Low, [], "-", TimeSpan.Zero, "-", "-", []);

        public IEnumerable<BehaviourFinding> Evaluate(LUAV.Intelligence.Rules.RuleTrigger trigger, LUAV.Intelligence.Rules.RuleContext context) =>
            throw new InvalidOperationException("boom");
    }
}