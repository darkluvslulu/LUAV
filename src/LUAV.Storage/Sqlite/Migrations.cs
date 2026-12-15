namespace LUAV.Storage.Sqlite;

/// <summary>
/// Ordered schema migrations. Index + 1 is the schema version stored in <c>PRAGMA user_version</c>.
/// Never edit a released migration; append a new one.
/// </summary>
internal static class Migrations
{
    public static readonly string[] All =
    [
        // v1: initial schema (M2).
        """
        CREATE TABLE alerts(
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            rule_version INTEGER NOT NULL CHECK (rule_version >= 1),
            severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 4),
            confidence REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
            explanation TEXT NOT NULL,
            subject_path TEXT
        ) STRICT;
        CREATE INDEX ix_alerts_created ON alerts(created_at);

        CREATE TABLE alert_evidence(
            alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
            ordinal INTEGER NOT NULL,
            kind INTEGER NOT NULL,
            ref_id TEXT NOT NULL,
            note TEXT,
            PRIMARY KEY (alert_id, ordinal)
        ) STRICT;

        CREATE TABLE audit_log(
            seq INTEGER PRIMARY KEY,
            at TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT,
            outcome INTEGER NOT NULL,
            detail TEXT,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL
        ) STRICT;
        CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
        CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

        CREATE TABLE scan_history(
            request_id TEXT PRIMARY KEY,
            path TEXT NOT NULL,
            outcome INTEGER NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT NOT NULL,
            files_scanned INTEGER NOT NULL,
            files_skipped INTEGER NOT NULL,
            files_failed INTEGER NOT NULL,
            detections INTEGER NOT NULL,
            errors INTEGER NOT NULL
        ) STRICT;
        CREATE INDEX ix_scan_history_started ON scan_history(started_at);

        CREATE TABLE health_history(
            id INTEGER PRIMARY KEY,
            component TEXT NOT NULL,
            status INTEGER NOT NULL,
            detail TEXT,
            observed_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX ix_health_component_time ON health_history(component, observed_at);

        CREATE TABLE settings(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        ) STRICT;
        """,
    ];
}