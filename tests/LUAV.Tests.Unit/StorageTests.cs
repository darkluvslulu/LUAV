using LUAV.Core.Persistence;
using LUAV.Domain.Detection;
using LUAV.Domain.Health;
using LUAV.Domain.Scanning;
using LUAV.Storage.Sqlite;

using Microsoft.Data.Sqlite;

namespace LUAV.Tests.Unit;

[Trait("Category", "Security")]
public sealed class StorageTests : IAsyncLifetime
{
    private readonly string _dir = Directory.CreateTempSubdirectory("luav-db-").FullName;
    private LuavDatabase _db = null!;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _db = new LuavDatabase(Path.Combine(_dir, "test.db"));
        Assert.True((await _db.InitializeAsync(Ct)).IsSuccess);
    }

    public ValueTask DisposeAsync()
    {
        SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task Migration_sets_schema_version_and_is_idempotent()
    {
        Assert.Equal(LuavDatabase.CurrentSchemaVersion, await _db.GetSchemaVersionAsync(Ct));
        Assert.True((await _db.InitializeAsync(Ct)).IsSuccess);
        Assert.Equal(LuavDatabase.CurrentSchemaVersion, await _db.GetSchemaVersionAsync(Ct));
    }

    [Fact]
    public async Task Newer_schema_is_refused()
    {
        await using (var c = await _db.OpenAsync(Ct))
        await using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "PRAGMA user_version = 999;";
            await cmd.ExecuteNonQueryAsync(Ct);
        }

        Assert.Equal("storage.schema.newer", (await _db.InitializeAsync(Ct)).Error?.Code);
    }

    [Fact]
    public async Task Alert_round_trips_with_evidence()
    {
        var store = new SqliteAlertStore(_db);
        var ev1 = EvidenceReference.Create(EvidenceKind.FileContent, new string('a', 64), "note").Value;
        var ev2 = EvidenceReference.Create(EvidenceKind.TelemetryEvent, Guid.NewGuid().ToString()).Value;
        var d = DetectionResult.Create("rule", 2, Severity.High, Confidence.Create(0.75).Value, "because", [ev1, ev2]).Value;
        var alert = new AlertRecord(Guid.NewGuid(), new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), d, @"C:\x.exe");

        Assert.True((await store.AddAsync(alert, Ct)).IsSuccess);
        var loaded = Assert.Single(await store.GetRecentAsync(10, Ct));

        Assert.Equal(alert.Id, loaded.Id);
        Assert.Equal(alert.CreatedAt, loaded.CreatedAt);
        Assert.Equal(@"C:\x.exe", loaded.SubjectPath);
        Assert.Equal(Severity.High, loaded.Detection.Severity);
        Assert.Equal(0.75, loaded.Detection.Confidence.Value);
        Assert.Equal([ev1, ev2], loaded.Detection.Evidence);
    }

    [Fact]
    public async Task Duplicate_alert_is_a_failure_not_an_exception()
    {
        var store = new SqliteAlertStore(_db);
        var d = DetectionResult.Create("r", 1, Severity.Low, Confidence.Create(1).Value, "e", [EvidenceReference.Create(EvidenceKind.AuditRecord, "1").Value]).Value;
        var a = new AlertRecord(Guid.NewGuid(), DateTimeOffset.UnixEpoch, d, null);
        Assert.True((await store.AddAsync(a, Ct)).IsSuccess);
        Assert.Equal("storage.alert.duplicate", (await store.AddAsync(a, Ct)).Error?.Code);
    }

    private static AuditEntry Entry(int i) => new(DateTimeOffset.UnixEpoch.AddSeconds(i), "service", $"action.{i}", null, AuditOutcome.Succeeded, null);

    [Fact]
    public async Task Audit_chain_verifies_and_is_sequential()
    {
        var log = new SqliteAuditLog(_db);
        Assert.Equal(1, (await log.AppendAsync(Entry(1), Ct)).Sequence);
        Assert.Equal(2, (await log.AppendAsync(Entry(2), Ct)).Sequence);
        Assert.True((await log.VerifyAsync(Ct)).IsSuccess);
    }

    [Fact]
    public async Task Audit_log_rejects_update_and_delete()
    {
        var log = new SqliteAuditLog(_db);
        await log.AppendAsync(Entry(1), Ct);
        await using var c = await _db.OpenAsync(Ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "UPDATE audit_log SET actor = 'attacker'";
        await Assert.ThrowsAsync<SqliteException>(() => cmd.ExecuteNonQueryAsync(Ct));
        cmd.CommandText = "DELETE FROM audit_log";
        await Assert.ThrowsAsync<SqliteException>(() => cmd.ExecuteNonQueryAsync(Ct));
    }

    [Fact]
    public async Task Audit_tampering_is_detected_even_if_triggers_are_bypassed()
    {
        var log = new SqliteAuditLog(_db);
        for (var i = 1; i <= 3; i++)
        {
            await log.AppendAsync(Entry(i), Ct);
        }

        // Simulate direct file tampering: drop the guard trigger and rewrite a row.
        await using (var c = await _db.OpenAsync(Ct))
        await using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "DROP TRIGGER audit_log_no_update; UPDATE audit_log SET actor = 'attacker' WHERE seq = 2;";
            await cmd.ExecuteNonQueryAsync(Ct);
        }

        var result = await log.VerifyAsync(Ct);
        Assert.Equal("audit.chain.broken", result.Error?.Code);
        Assert.Contains("2", result.Error!.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Concurrent_appends_do_not_fork_the_chain()
    {
        var log = new SqliteAuditLog(_db);
        await Task.WhenAll(Enumerable.Range(1, 20).Select(i => log.AppendAsync(Entry(i), Ct)));
        Assert.True((await log.VerifyAsync(Ct)).IsSuccess);
        Assert.Equal(20, (await log.GetRecentAsync(100, Ct)).Count);
    }

    [Fact]
    public async Task Scan_history_records_summary()
    {
        var store = new SqliteScanHistoryStore(_db);
        var req = ScanRequest.Create(@"C:\data").Value;
        var res = new ScanResult(req.Id, ScanOutcome.CompletedWithErrors, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch.AddSeconds(5), 10, 2, 1, [], [new("e", "m")]);
        await store.AddAsync(req, res, Ct);
        var e = Assert.Single(await store.GetRecentAsync(5, Ct));
        Assert.Equal(req.Id, e.RequestId);
        Assert.Equal(@"C:\data", e.Path);
        Assert.Equal(ScanOutcome.CompletedWithErrors, e.Outcome);
        Assert.Equal((10, 2, 1, 0, 1), (e.FilesScanned, e.FilesSkipped, e.FilesFailed, e.DetectionCount, e.ErrorCount));
    }

    [Fact]
    public async Task Health_history_records_and_prunes()
    {
        var store = new SqliteHealthHistoryStore(_db);
        var t0 = DateTimeOffset.UnixEpoch;
        await store.AddAsync([new("storage", HealthStatus.Healthy, null, t0), new("storage", HealthStatus.Faulted, "x", t0.AddDays(10))], Ct);
        Assert.Equal(HealthStatus.Faulted, (await store.GetRecentAsync("storage", 10, Ct))[0].Status);
        Assert.Equal(1, await store.PruneAsync(t0.AddDays(5), Ct));
        Assert.Single(await store.GetRecentAsync("storage", 10, Ct));
    }

    [Fact]
    public async Task Settings_validate_keys_and_values()
    {
        var store = new SqliteSettingsStore(_db, TimeProvider.System);
        Assert.True((await store.SetAsync("scan.max_size", "123", Ct)).IsSuccess);
        Assert.True((await store.SetAsync("scan.max_size", "456", Ct)).IsSuccess);
        Assert.Equal("456", await store.GetAsync("scan.max_size", Ct));
        Assert.Equal("settings.key.invalid", (await store.SetAsync("Bad Key; DROP", "x", Ct)).Error?.Code);
        Assert.Equal("settings.value.invalid", (await store.SetAsync("k", new string('v', 5000), Ct)).Error?.Code);
        Assert.Null(await store.GetAsync("missing", Ct));
    }
}