using System.Text.Json;
using System.Text.Json.Serialization;

using LUAV.Core.Persistence;
using LUAV.Domain.Detection;
using LUAV.Domain.Intelligence;
using LUAV.Domain.Results;

using Microsoft.Data.Sqlite;

namespace LUAV.Storage.Sqlite;

/// <summary>
/// SQLite-backed intelligence store (schema v3). An alert revision is written in one transaction together with the
/// events and processes its evidence refers to, so every evidence reference resolves to a row.
/// </summary>
public sealed class SqliteIntelligenceStore(LuavDatabase db) : IIntelligenceStore
{
    /// <inheritdoc />
    public async Task<Result> SaveAlertAsync(IntelAlert alert, IReadOnlyList<StoredEvent> events, IReadOnlyList<ProcessRecord> processes, AlertHistoryEntry change, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(alert);
        ArgumentNullException.ThrowIfNull(events);
        ArgumentNullException.ThrowIfNull(processes);
        ArgumentNullException.ThrowIfNull(change);
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            var stored = await ScalarAsync(c, tx, "SELECT revision FROM intel_alerts WHERE alert_id=$id", ct, ("$id", alert.Id.ToString())).ConfigureAwait(false);
            if (stored is long rev && alert.Revision <= rev)
            {
                await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                return new Error("intel.alert.stale", $"Alert {alert.Id} is at revision {rev}; revision {alert.Revision} is not newer.");
            }

            if (stored is null)
            {
                // A new alert whose findings were all stored before (re-ingested evidence) is a duplicate.
                var known = 0;
                foreach (var f in alert.Findings)
                {
                    if (await ScalarAsync(c, tx, "SELECT 1 FROM intel_alert_findings WHERE fingerprint=$f", ct, ("$f", f.Fingerprint)).ConfigureAwait(false) is not null)
                    {
                        known++;
                    }
                }

                if (known == alert.Findings.Count && known > 0)
                {
                    await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                    return new Error("intel.alert.duplicate", "Every finding of this alert is already stored.");
                }
            }

            foreach (var p in processes)
            {
                await ExecAsync(c, tx, """
                    INSERT INTO intel_processes VALUES ($k,$pid,$parent,$po,$img,$cmd,$sid,$start,$exit,$unc,$sha,$now)
                    ON CONFLICT(instance_key) DO UPDATE SET
                        parent_key=coalesce(excluded.parent_key, parent_key), parent_observed=max(parent_observed, excluded.parent_observed),
                        image_path=coalesce(excluded.image_path, image_path), command_line=coalesce(excluded.command_line, command_line),
                        user_sid=coalesce(excluded.user_sid, user_sid), exited_at=coalesce(excluded.exited_at, exited_at),
                        image_sha256=coalesce(excluded.image_sha256, image_sha256), updated_at=excluded.updated_at
                    """, ct,
                    ("$k", p.InstanceKey), ("$pid", p.ProcessId), ("$parent", p.ParentKey), ("$po", p.ParentObserved ? 1 : 0), ("$img", p.ImagePath),
                    ("$cmd", p.CommandLine is { Length: > 4096 } cl ? cl[..4096] : p.CommandLine), ("$sid", p.UserSid), ("$start", T(p.Started)), ("$exit", T(p.Exited)),
                    ("$unc", p.IdentityUncertain ? 1 : 0), ("$sha", p.ImageSha256), ("$now", Db.Time(change.At))).ConfigureAwait(false);
            }

            foreach (var e in events)
            {
                await ExecAsync(c, tx, "INSERT OR IGNORE INTO intel_events VALUES ($id,$src,$seq,$act,$ts,$rx,$late,$pk,$pid,$subj,$det)", ct,
                    ("$id", e.EventId.ToString()), ("$src", e.SourceId), ("$seq", e.Sequence), ("$act", e.Action), ("$ts", Db.Time(e.Timestamp)), ("$rx", Db.Time(e.ReceivedAt)),
                    ("$late", e.Late ? 1 : 0), ("$pk", e.ProcessKey), ("$pid", e.ProcessId), ("$subj", e.Subject), ("$det", e.Detail)).ConfigureAwait(false);
            }

            var a = alert.Assessment;
            await ExecAsync(c, tx, """
                INSERT INTO intel_alerts VALUES ($id,$inc,$title,$desc,$status,$sev,$conf,$comp,$first,$last,$rev,$eng,$asm,$subj,$find)
                ON CONFLICT(alert_id) DO UPDATE SET title=excluded.title, description=excluded.description, status=excluded.status,
                    severity=excluded.severity, confidence=excluded.confidence, completeness=excluded.completeness,
                    first_observed=excluded.first_observed, last_observed=excluded.last_observed, revision=excluded.revision,
                    engine_version=excluded.engine_version, assessment_json=excluded.assessment_json, subjects_json=excluded.subjects_json,
                    findings_json=excluded.findings_json
                """, ct,
                ("$id", alert.Id.ToString()), ("$inc", alert.IncidentKey), ("$title", alert.Title), ("$desc", alert.Description), ("$status", (int)alert.Status),
                ("$sev", (int)a.Severity), ("$conf", a.Confidence.Value), ("$comp", (int)a.Completeness), ("$first", Db.Time(alert.FirstObserved)), ("$last", Db.Time(alert.LastObserved)),
                ("$rev", alert.Revision), ("$eng", alert.EngineVersion),
                ("$asm", JsonSerializer.Serialize(AssessmentDto.From(a), IntelJson.Default.AssessmentDto)),
                ("$subj", JsonSerializer.Serialize(new SubjectsDto(alert.Processes, alert.Files, alert.Network), IntelJson.Default.SubjectsDto)),
                ("$find", JsonSerializer.Serialize(alert.Findings.Select(FindingDto.From).ToList(), IntelJson.Default.ListFindingDto))).ConfigureAwait(false);

            foreach (var f in alert.Findings)
            {
                await ExecAsync(c, tx, "INSERT OR IGNORE INTO intel_alert_findings VALUES ($f,$id,$r,$at)", ct,
                    ("$f", f.Fingerprint), ("$id", alert.Id.ToString()), ("$r", f.RuleId), ("$at", Db.Time(f.ObservedAt))).ConfigureAwait(false);
            }

            foreach (var e in events)
            {
                await ExecAsync(c, tx, "INSERT OR IGNORE INTO intel_alert_events VALUES ($id,$e)", ct, ("$id", alert.Id.ToString()), ("$e", e.EventId.ToString())).ConfigureAwait(false);
            }

            await ExecAsync(c, tx, "INSERT OR IGNORE INTO intel_alert_history VALUES ($id,$rev,$at,$actor,$change,$detail)", ct,
                ("$id", alert.Id.ToString()), ("$rev", change.Revision), ("$at", Db.Time(change.At)), ("$actor", change.Actor), ("$change", change.Change), ("$detail", change.Detail)).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
            return Result.Success();
        }
        catch (SqliteException ex)
        {
            await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
            return new Error("intel.store.write", $"Alert {alert.Id} revision {alert.Revision} not stored: {ex.Message}");
        }
    }

    /// <inheritdoc />
    public async Task<Result> AddGapsAsync(IReadOnlyList<TelemetryGap> gaps, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(gaps);
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            foreach (var g in gaps)
            {
                await ExecAsync(c, tx, "INSERT OR IGNORE INTO intel_telemetry_gaps VALUES ($id,$src,$kind,$at,$n,$d)", ct,
                    ("$id", g.Id.ToString()), ("$src", g.SourceId), ("$kind", g.Kind), ("$at", Db.Time(g.At)), ("$n", g.Count), ("$d", g.Detail.Length <= 1000 ? g.Detail : g.Detail[..1000])).ConfigureAwait(false);
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);
            return Result.Success();
        }
        catch (SqliteException ex)
        {
            await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
            return new Error("intel.store.write", $"Telemetry gaps not stored: {ex.Message}");
        }
    }

    /// <inheritdoc />
    public async Task<Result<IntelAlert>> SetStatusAsync(Guid alertId, int expectedRevision, AlertStatus status, string actor, string reason, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        ArgumentNullException.ThrowIfNull(reason);
        var current = await GetAlertAsync(alertId, ct).ConfigureAwait(false);
        if (current is null)
        {
            return new Error("intel.alert.not_found", $"No alert {alertId}.");
        }

        if (current.Revision != expectedRevision)
        {
            return new Error("intel.alert.stale", $"Alert is at revision {current.Revision}, not {expectedRevision}.");
        }

        if (!AlertTransitions.IsAllowed(current.Status, status))
        {
            return new Error("intel.alert.transition", $"{current.Status} → {status} is not allowed.");
        }

        var next = current with { Status = status, Revision = current.Revision + 1 };
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct).ConfigureAwait(false);
        var n = await ExecAsync(c, tx, "UPDATE intel_alerts SET status=$s, revision=$next WHERE alert_id=$id AND revision=$rev", ct,
            ("$s", (int)status), ("$next", next.Revision), ("$id", alertId.ToString()), ("$rev", expectedRevision)).ConfigureAwait(false);
        if (n != 1)
        {
            await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
            return new Error("intel.alert.stale", "The alert changed while the status was being set.");
        }

        await ExecAsync(c, tx, "INSERT INTO intel_alert_history VALUES ($id,$rev,$at,$actor,$change,$detail)", ct,
            ("$id", alertId.ToString()), ("$rev", next.Revision), ("$at", Db.Time(DateTimeOffset.UtcNow)), ("$actor", actor), ("$change", $"status:{status}"),
            ("$detail", reason.Length <= 1000 ? reason : reason[..1000])).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return next;
    }

    /// <inheritdoc />
    public async Task<IntelAlert?> GetAlertAsync(Guid alertId, CancellationToken ct)
    {
        var found = await QueryAlertsAsync("WHERE alert_id=$id", 1, ct, ("$id", alertId.ToString())).ConfigureAwait(false);
        return found.Count > 0 ? found[0] : null;
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<IntelAlert>> GetAlertsAsync(int limit, CancellationToken ct) => QueryAlertsAsync(string.Empty, limit, ct);

    /// <inheritdoc />
    public async Task<bool> HasFindingAsync(string fingerprint, CancellationToken ct)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        return await ScalarAsync(c, null, "SELECT 1 FROM intel_alert_findings WHERE fingerprint=$f", ct, ("$f", fingerprint)).ConfigureAwait(false) is not null;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<AlertHistoryEntry>> GetHistoryAsync(Guid alertId, CancellationToken ct)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Db.Command(c, "SELECT revision, at, actor, change, detail FROM intel_alert_history WHERE alert_id=$id ORDER BY revision, at", null, ("$id", alertId.ToString()));
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var list = new List<AlertHistoryEntry>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new AlertHistoryEntry(alertId, (int)r.GetInt64(0), Db.ParseTime(r.GetString(1)), r.GetString(2), r.GetString(3), r.GetString(4)));
        }

        return list;
    }

    /// <inheritdoc />
    public async Task<bool> ResolvesAsync(IntelEvidence evidence, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        var sql = evidence.Kind switch
        {
            IntelEvidenceKind.Event => "SELECT 1 FROM intel_events WHERE event_id=$id",
            IntelEvidenceKind.Inspection => "SELECT 1 FROM inspections WHERE scan_id=$id",
            IntelEvidenceKind.Process => "SELECT 1 FROM intel_processes WHERE instance_key=$id",
            IntelEvidenceKind.TelemetryGap => "SELECT 1 FROM intel_telemetry_gaps WHERE gap_id=$id",
            _ => null,
        };
        if (sql is null)
        {
            return false;
        }

        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        return await ScalarAsync(c, null, sql, ct, ("$id", evidence.Id)).ConfigureAwait(false) is not null;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<TimelineEntry>> GetTimelineAsync(TimelineQuery query, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(query);
        var limit = Math.Clamp(query.Limit, 1, 10_000);
        var from = Db.Time(query.From ?? DateTimeOffset.MinValue.AddYears(1));
        var to = Db.Time(query.To ?? DateTimeOffset.MaxValue.AddYears(-1));
        var key = query.Key ?? string.Empty;

        // Which events: linked to the alert(s), attributed to the process, to processes with that image hash, or in range.
        var eventFilter = query.Scope switch
        {
            TimelineScope.Alert => "e.event_id IN (SELECT event_id FROM intel_alert_events WHERE alert_id=$k)",
            TimelineScope.Incident => "e.event_id IN (SELECT ae.event_id FROM intel_alert_events ae JOIN intel_alerts a ON a.alert_id=ae.alert_id WHERE a.incident_key=$k)",
            TimelineScope.Process => "e.process_key=$k",
            TimelineScope.Sha256 => "e.process_key IN (SELECT instance_key FROM intel_processes WHERE image_sha256=$k)",
            _ => "1=1",
        };
        var alertFilter = query.Scope switch
        {
            TimelineScope.Alert => "a.alert_id=$k",
            TimelineScope.Incident => "a.incident_key=$k",
            TimelineScope.Process => "a.alert_id IN (SELECT alert_id FROM intel_alert_events ae JOIN intel_events e ON e.event_id=ae.event_id WHERE e.process_key=$k)",
            TimelineScope.Sha256 => "a.alert_id IN (SELECT ae.alert_id FROM intel_alert_events ae JOIN intel_events e ON e.event_id=ae.event_id JOIN intel_processes p ON p.instance_key=e.process_key WHERE p.image_sha256=$k)",
            _ => "1=1",
        };
        var inspectionFilter = query.Scope switch
        {
            TimelineScope.Sha256 => "i.sha256=$k",
            TimelineScope.Process => "i.sha256 IN (SELECT image_sha256 FROM intel_processes WHERE instance_key=$k)",
            TimelineScope.TimeRange => "1=1",
            _ => "i.scan_id IN (SELECT value FROM intel_alerts a, json_each(a.subjects_json, '$.Files') WHERE " + alertFilter + ")",
        };

#pragma warning disable CA2100 // Filters above are constant strings selected by an enum; values are bound as parameters.
        var sql = $"""
            SELECT ts, CASE WHEN late=1 THEN 1 ELSE 0 END, 'event:' || action, process_key, subject || coalesce(' ' || detail, ''), event_id
              FROM intel_events e WHERE {eventFilter} AND ts BETWEEN $from AND $to
            UNION ALL
            SELECT h.at, 2, 'alert:' || h.change, NULL, a.title || ' (rev ' || h.revision || ', ' || h.actor || ')', a.alert_id
              FROM intel_alert_history h JOIN intel_alerts a ON a.alert_id=h.alert_id WHERE {alertFilter} AND h.at BETWEEN $from AND $to
            UNION ALL
            SELECT i.completed_at, 2, 'inspection', NULL, i.path || ': verdict ' || i.verdict || ' — ' || i.reason, i.scan_id
              FROM inspections i WHERE i.parent_scan_id IS NULL AND {inspectionFilter} AND i.completed_at BETWEEN $from AND $to
            ORDER BY 1 LIMIT $limit
            """;
#pragma warning restore CA2100
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Db.Command(c, sql, null, ("$k", key), ("$from", from), ("$to", to), ("$limit", limit));
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var list = new List<TimelineEntry>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new TimelineEntry(Db.ParseTime(r.GetString(0)), (TimingQuality)r.GetInt64(1), r.GetString(2), Db.NullableString(r, 3), r.GetString(4), r.GetString(5)));
        }

        return list;
    }

    /// <inheritdoc />
    public async Task<int> PruneAsync(DateTimeOffset cutoff, CancellationToken ct)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct).ConfigureAwait(false);
        var t = Db.Time(cutoff);
        var n = await ExecAsync(c, tx, "DELETE FROM intel_alerts WHERE status IN (3,4) AND last_observed < $t", ct, ("$t", t)).ConfigureAwait(false);
        n += await ExecAsync(c, tx, "DELETE FROM intel_events WHERE ts < $t AND event_id NOT IN (SELECT event_id FROM intel_alert_events)", ct, ("$t", t)).ConfigureAwait(false);
        n += await ExecAsync(c, tx, """
            DELETE FROM intel_processes WHERE updated_at < $t
              AND instance_key NOT IN (SELECT process_key FROM intel_events WHERE process_key IS NOT NULL)
              AND instance_key NOT IN (SELECT value FROM intel_alerts, json_each(subjects_json, '$.Processes'))
            """, ct, ("$t", t)).ConfigureAwait(false);
        n += await ExecAsync(c, tx, "DELETE FROM intel_telemetry_gaps WHERE at < $t", ct, ("$t", t)).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return n;
    }

    private async Task<IReadOnlyList<IntelAlert>> QueryAlertsAsync(string where, int limit, CancellationToken ct, params (string, object?)[] args)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
#pragma warning disable CA2100 // where is one of two constant strings.
        await using var cmd = Db.Command(c, $"SELECT alert_id, incident_key, title, description, status, first_observed, last_observed, revision, engine_version, assessment_json, subjects_json, findings_json FROM intel_alerts {where} ORDER BY last_observed DESC LIMIT $limit", null,
            [.. args, ("$limit", Math.Clamp(limit, 1, 10_000))]);
#pragma warning restore CA2100
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var list = new List<IntelAlert>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            var subjects = JsonSerializer.Deserialize(r.GetString(10), IntelJson.Default.SubjectsDto)!;
            var findings = JsonSerializer.Deserialize(r.GetString(11), IntelJson.Default.ListFindingDto)!;
            list.Add(new IntelAlert(Guid.Parse(r.GetString(0)), r.GetString(1), r.GetString(2), r.GetString(3), (AlertStatus)r.GetInt64(4),
                Db.ParseTime(r.GetString(5)), Db.ParseTime(r.GetString(6)),
                JsonSerializer.Deserialize(r.GetString(9), IntelJson.Default.AssessmentDto)!.ToModel(),
                subjects.Processes, subjects.Files, subjects.Network, [.. findings.Select(f => f.ToModel())], (int)r.GetInt64(7), r.GetString(8)));
        }

        return list;
    }

    private static string? T(DateTimeOffset? t) => t is { } v ? Db.Time(v) : null;

    private static async Task<int> ExecAsync(SqliteConnection c, SqliteTransaction? tx, string sql, CancellationToken ct, params (string, object?)[] args)
    {
        await using var cmd = Db.Command(c, sql, tx, args);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task<object?> ScalarAsync(SqliteConnection c, SqliteTransaction? tx, string sql, CancellationToken ct, params (string, object?)[] args)
    {
        await using var cmd = Db.Command(c, sql, tx, args);
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
    }
}

/// <summary>Stored form of a finding (confidence as a plain number, validated on read).</summary>
internal sealed record FindingDto(string RuleId, int RuleVersion, string Category, int Severity, double Confidence, string Subject, DateTimeOffset ObservedAt, string Explanation, List<IntelEvidence> Evidence, bool Weak, string Group)
{
    public static FindingDto From(BehaviourFinding f) => new(f.RuleId, f.RuleVersion, f.Category, (int)f.Severity, f.Confidence.Value, f.SubjectProcess, f.ObservedAt, f.Explanation, [.. f.Evidence], f.Weak, f.IndependenceGroup);

    public BehaviourFinding ToModel() => new(RuleId, RuleVersion, Category, (Severity)Severity, Domain.Detection.Confidence.Create(Confidence).Value, Subject, ObservedAt, Explanation, Evidence, Weak, Group);
}

/// <summary>Stored form of an assessment.</summary>
internal sealed record AssessmentDto(int Severity, double Confidence, int EvidenceCount, int IndependentGroups, string Reliability, int Completeness, string Impact, List<string> Explanation)
{
    public static AssessmentDto From(RiskAssessment a) => new((int)a.Severity, a.Confidence.Value, a.EvidenceCount, a.IndependentGroups, a.Reliability, (int)a.Completeness, a.Impact, [.. a.Explanation]);

    public RiskAssessment ToModel() => new((Severity)Severity, Domain.Detection.Confidence.Create(Confidence).Value, EvidenceCount, IndependentGroups, Reliability, (TelemetryCompleteness)Completeness, Impact, Explanation);
}

/// <summary>Stored alert subjects.</summary>
internal sealed record SubjectsDto(IReadOnlyList<string> Processes, IReadOnlyList<string> Files, IReadOnlyList<string> Network);

[JsonSerializable(typeof(List<FindingDto>))]
[JsonSerializable(typeof(AssessmentDto))]
[JsonSerializable(typeof(SubjectsDto))]
internal sealed partial class IntelJson : JsonSerializerContext;