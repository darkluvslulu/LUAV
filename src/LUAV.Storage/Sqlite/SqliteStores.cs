using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

using LUAV.Core.Persistence;
using LUAV.Domain.Detection;
using LUAV.Domain.Health;
using LUAV.Domain.Results;
using LUAV.Domain.Scanning;

using Microsoft.Data.Sqlite;

namespace LUAV.Storage.Sqlite;

/// <summary>SQLite-backed alert store.</summary>
public sealed class SqliteAlertStore(LuavDatabase db) : IAlertStore
{
    /// <inheritdoc />
    public async Task<Result> AddAsync(AlertRecord alert, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(alert);
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct).ConfigureAwait(false);
        var d = alert.Detection;
        try
        {
            await using (var cmd = Db.Command(c, "INSERT INTO alerts VALUES ($id,$at,$rule,$ver,$sev,$conf,$expl,$path)", tx,
                ("$id", alert.Id.ToString()), ("$at", Db.Time(alert.CreatedAt)), ("$rule", d.RuleId), ("$ver", d.RuleVersion),
                ("$sev", (int)d.Severity), ("$conf", d.Confidence.Value), ("$expl", d.Explanation), ("$path", alert.SubjectPath)))
            {
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            for (var i = 0; i < d.Evidence.Count; i++)
            {
                var e = d.Evidence[i];
                await using var cmd = Db.Command(c, "INSERT INTO alert_evidence VALUES ($a,$o,$k,$r,$n)", tx,
                    ("$a", alert.Id.ToString()), ("$o", i), ("$k", (int)e.Kind), ("$r", e.Id), ("$n", e.Note));
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);
            return Result.Success();
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode == 19) // SQLITE_CONSTRAINT
        {
            return new Error("storage.alert.duplicate", "An alert with this id already exists.");
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<AlertRecord>> GetRecentAsync(int limit, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        var rows = new List<(Guid Id, DateTimeOffset At, string Rule, int Ver, int Sev, double Conf, string Expl, string? Path)>();
        await using (var cmd = Db.Command(c, "SELECT id, created_at, rule_id, rule_version, severity, confidence, explanation, subject_path FROM alerts ORDER BY created_at DESC LIMIT $n", null, ("$n", limit)))
        await using (var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                rows.Add((Guid.Parse(r.GetString(0)), Db.ParseTime(r.GetString(1)), r.GetString(2), r.GetInt32(3), r.GetInt32(4), r.GetDouble(5), r.GetString(6), Db.NullableString(r, 7)));
            }
        }

        var result = new List<AlertRecord>(rows.Count);
        foreach (var row in rows)
        {
            var evidence = new List<EvidenceReference>();
            await using (var cmd = Db.Command(c, "SELECT kind, ref_id, note FROM alert_evidence WHERE alert_id = $a ORDER BY ordinal", null, ("$a", row.Id.ToString())))
            await using (var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
            {
                while (await r.ReadAsync(ct).ConfigureAwait(false))
                {
                    evidence.Add(Require(EvidenceReference.Create((EvidenceKind)r.GetInt32(0), r.GetString(1), Db.NullableString(r, 2)), row.Id));
                }
            }

            var detection = Require(DetectionResult.Create(row.Rule, row.Ver, (Severity)row.Sev, Require(Confidence.Create(row.Conf), row.Id), row.Expl, evidence), row.Id);
            result.Add(new AlertRecord(row.Id, row.At, detection, row.Path));
        }

        return result;
    }

    private static T Require<T>(Result<T> r, Guid id) =>
        r.IsSuccess ? r.Value : throw new InvalidDataException($"Stored alert {id} is invalid: {r.Error!.Code}");
}

/// <summary>SQLite-backed append-only audit log with a SHA-256 hash chain.</summary>
public sealed class SqliteAuditLog(LuavDatabase db) : IAuditLog
{
    /// <summary>Previous-hash value of the first entry.</summary>
    public static readonly string GenesisHash = new('0', 64);

    /// <inheritdoc />
    public async Task<StoredAuditEntry> AppendAsync(AuditEntry entry, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentException.ThrowIfNullOrWhiteSpace(entry.Actor);
        ArgumentException.ThrowIfNullOrWhiteSpace(entry.Action);

        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        // IMMEDIATE: take the write lock before reading the tail so concurrent appends cannot fork the chain.
        await LuavDatabase.ExecAsync(c, "BEGIN IMMEDIATE;", ct).ConfigureAwait(false);
        try
        {
            long seq;
            string prev;
            await using (var cmd = Db.Command(c, "SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1"))
            await using (var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
            {
                (seq, prev) = await r.ReadAsync(ct).ConfigureAwait(false) ? (r.GetInt64(0) + 1, r.GetString(1)) : (1L, GenesisHash);
            }

            var hash = ComputeHash(prev, seq, entry);
            await using (var cmd = Db.Command(c, "INSERT INTO audit_log VALUES ($s,$at,$actor,$act,$tgt,$out,$det,$prev,$hash)", null,
                ("$s", seq), ("$at", Db.Time(entry.At)), ("$actor", entry.Actor), ("$act", entry.Action), ("$tgt", entry.Target),
                ("$out", (int)entry.Outcome), ("$det", entry.Detail), ("$prev", prev), ("$hash", hash)))
            {
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await LuavDatabase.ExecAsync(c, "COMMIT;", ct).ConfigureAwait(false);
            return new StoredAuditEntry(seq, entry, hash);
        }
        catch
        {
            await LuavDatabase.ExecAsync(c, "ROLLBACK;", CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<StoredAuditEntry>> GetRecentAsync(int limit, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Db.Command(c, "SELECT seq, at, actor, action, target, outcome, detail, hash FROM audit_log ORDER BY seq DESC LIMIT $n", null, ("$n", limit));
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var list = new List<StoredAuditEntry>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new StoredAuditEntry(r.GetInt64(0), Read(r), r.GetString(7)));
        }

        return list;
    }

    /// <inheritdoc />
    public async Task<Result> VerifyAsync(CancellationToken ct)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Db.Command(c, "SELECT seq, at, actor, action, target, outcome, detail, prev_hash, hash FROM audit_log ORDER BY seq");
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var expectedPrev = GenesisHash;
        var expectedSeq = 1L;
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            var seq = r.GetInt64(0);
            if (seq != expectedSeq)
            {
                return new Error("audit.chain.gap", $"Audit sequence gap before entry {seq} (expected {expectedSeq}).");
            }

            var prev = r.GetString(7);
            if (!string.Equals(prev, expectedPrev, StringComparison.Ordinal) ||
                !string.Equals(r.GetString(8), ComputeHash(prev, seq, Read(r)), StringComparison.Ordinal))
            {
                return new Error("audit.chain.broken", $"Audit entry {seq} does not verify.");
            }

            expectedPrev = r.GetString(8);
            expectedSeq++;
        }

        return Result.Success();
    }

    internal static string ComputeHash(string prev, long seq, AuditEntry e)
    {
        var canonical = string.Join('\n', prev, seq.ToString(System.Globalization.CultureInfo.InvariantCulture), Db.Time(e.At), e.Actor, e.Action, e.Target ?? string.Empty, ((int)e.Outcome).ToString(System.Globalization.CultureInfo.InvariantCulture), e.Detail ?? string.Empty);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    private static AuditEntry Read(SqliteDataReader r) =>
        new(Db.ParseTime(r.GetString(1)), r.GetString(2), r.GetString(3), Db.NullableString(r, 4), (AuditOutcome)r.GetInt32(5), Db.NullableString(r, 6));
}

/// <summary>SQLite-backed scan history.</summary>
public sealed class SqliteScanHistoryStore(LuavDatabase db) : IScanHistoryStore
{
    /// <inheritdoc />
    public async Task AddAsync(ScanRequest request, ScanResult result, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(result);
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Db.Command(c, "INSERT INTO scan_history VALUES ($id,$p,$o,$s,$e,$sc,$sk,$f,$d,$err)", null,
            ("$id", result.RequestId.ToString()), ("$p", request.Path), ("$o", (int)result.Outcome), ("$s", Db.Time(result.StartedAt)), ("$e", Db.Time(result.CompletedAt)),
            ("$sc", result.FilesScanned), ("$sk", result.FilesSkipped), ("$f", result.FilesFailed), ("$d", result.Detections.Count), ("$err", result.Errors.Count));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ScanHistoryEntry>> GetRecentAsync(int limit, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Db.Command(c, "SELECT * FROM scan_history ORDER BY started_at DESC LIMIT $n", null, ("$n", limit));
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var list = new List<ScanHistoryEntry>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new ScanHistoryEntry(Guid.Parse(r.GetString(0)), r.GetString(1), (ScanOutcome)r.GetInt32(2), Db.ParseTime(r.GetString(3)), Db.ParseTime(r.GetString(4)),
                r.GetInt32(5), r.GetInt32(6), r.GetInt32(7), r.GetInt32(8), r.GetInt32(9)));
        }

        return list;
    }
}

/// <summary>SQLite-backed health history.</summary>
public sealed class SqliteHealthHistoryStore(LuavDatabase db) : IHealthHistoryStore
{
    /// <inheritdoc />
    public async Task AddAsync(IEnumerable<ComponentHealth> snapshots, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(snapshots);
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct).ConfigureAwait(false);
        foreach (var s in snapshots)
        {
            await using var cmd = Db.Command(c, "INSERT INTO health_history(component, status, detail, observed_at) VALUES ($c,$s,$d,$t)", tx,
                ("$c", s.Component), ("$s", (int)s.Status), ("$d", s.Detail), ("$t", Db.Time(s.ObservedAt)));
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ComponentHealth>> GetRecentAsync(string component, int limit, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Db.Command(c, "SELECT component, status, detail, observed_at FROM health_history WHERE component = $c ORDER BY observed_at DESC, id DESC LIMIT $n", null, ("$c", component), ("$n", limit));
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var list = new List<ComponentHealth>();
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new ComponentHealth(r.GetString(0), (HealthStatus)r.GetInt32(1), Db.NullableString(r, 2), Db.ParseTime(r.GetString(3))));
        }

        return list;
    }

    /// <inheritdoc />
    public async Task<int> PruneAsync(DateTimeOffset cutoff, CancellationToken ct)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Db.Command(c, "DELETE FROM health_history WHERE observed_at < $t", null, ("$t", Db.Time(cutoff)));
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}

/// <summary>SQLite-backed runtime settings with strict key validation.</summary>
public sealed partial class SqliteSettingsStore(LuavDatabase db, TimeProvider time) : ISettingsStore
{
    /// <summary>Maximum value length.</summary>
    public const int MaxValueLength = 4096;

    /// <inheritdoc />
    public async Task<string?> GetAsync(string key, CancellationToken ct)
    {
        if (!KeyPattern().IsMatch(key ?? string.Empty))
        {
            return null;
        }

        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Db.Command(c, "SELECT value FROM settings WHERE key = $k", null, ("$k", key));
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
    }

    /// <inheritdoc />
    public async Task<Result> SetAsync(string key, string value, CancellationToken ct)
    {
        if (!KeyPattern().IsMatch(key ?? string.Empty))
        {
            return Error.Validation("settings.key.invalid", "Keys are 1-128 chars of a-z, 0-9, '.', '_' or '-'.");
        }

        if (value is null || value.Length > MaxValueLength)
        {
            return Error.Validation("settings.value.invalid", $"Value is required and at most {MaxValueLength} characters.");
        }

        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = Db.Command(c, "INSERT INTO settings VALUES ($k,$v,$t) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at", null,
            ("$k", key), ("$v", value), ("$t", Db.Time(time.GetUtcNow())));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        return Result.Success();
    }

    [GeneratedRegex("^[a-z0-9._-]{1,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyPattern();
}