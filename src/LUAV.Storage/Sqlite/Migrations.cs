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

        // v2: static inspection results (M5). One row per inspected file or archive member (parent_scan_id links
        // members to their archive). Content is never stored: hashes, verdict, stage outcomes, findings and detections.
        """
        CREATE TABLE inspections(
            scan_id TEXT PRIMARY KEY,
            parent_scan_id TEXT REFERENCES inspections(scan_id) ON DELETE CASCADE,
            path TEXT NOT NULL,
            sha256 TEXT CHECK (sha256 IS NULL OR length(sha256) = 64),
            sha512 TEXT CHECK (sha512 IS NULL OR length(sha512) = 128),
            size INTEGER CHECK (size IS NULL OR size >= 0),
            format TEXT NOT NULL,
            verdict INTEGER NOT NULL CHECK (verdict BETWEEN 0 AND 6),
            confidence REAL CHECK (confidence IS NULL OR confidence BETWEEN 0 AND 1),
            reason TEXT NOT NULL,
            engine_version TEXT NOT NULL,
            ruleset_version TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT NOT NULL,
            stages_json TEXT NOT NULL,
            findings_json TEXT NOT NULL,
            signature_json TEXT
        ) STRICT;
        CREATE INDEX ix_inspections_started ON inspections(started_at);
        CREATE INDEX ix_inspections_sha256 ON inspections(sha256);
        CREATE INDEX ix_inspections_parent ON inspections(parent_scan_id);

        CREATE TABLE inspection_detections(
            scan_id TEXT NOT NULL REFERENCES inspections(scan_id) ON DELETE CASCADE,
            ordinal INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            rule_version INTEGER NOT NULL CHECK (rule_version >= 1),
            category TEXT NOT NULL,
            severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 4),
            confidence REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
            explanation TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            PRIMARY KEY (scan_id, ordinal)
        ) STRICT;
        """,

        // v3 (M6): intelligence. Events are kept only when an alert or timeline refers to them; alerts keep an
        // append-only history; evidence references resolve to rows in these tables or in inspections.
        """
        CREATE TABLE intel_processes(
            instance_key TEXT PRIMARY KEY,
            pid INTEGER NOT NULL CHECK (pid >= 0),
            parent_key TEXT,
            parent_observed INTEGER NOT NULL CHECK (parent_observed IN (0,1)),
            image_path TEXT,
            command_line TEXT CHECK (command_line IS NULL OR length(command_line) <= 4096),
            user_sid TEXT,
            started_at TEXT,
            exited_at TEXT,
            identity_uncertain INTEGER NOT NULL CHECK (identity_uncertain IN (0,1)),
            image_sha256 TEXT CHECK (image_sha256 IS NULL OR length(image_sha256) = 64),
            updated_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX ix_intel_processes_parent ON intel_processes(parent_key);
        CREATE INDEX ix_intel_processes_sha256 ON intel_processes(image_sha256);

        CREATE TABLE intel_events(
            event_id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL,
            sequence INTEGER NOT NULL,
            action TEXT NOT NULL,
            ts TEXT NOT NULL,
            received_at TEXT NOT NULL,
            late INTEGER NOT NULL CHECK (late IN (0,1)),
            process_key TEXT,
            pid INTEGER,
            subject TEXT NOT NULL,
            detail TEXT
        ) STRICT;
        CREATE INDEX ix_intel_events_ts ON intel_events(ts);
        CREATE INDEX ix_intel_events_process ON intel_events(process_key, ts);

        CREATE TABLE intel_telemetry_gaps(
            gap_id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            at TEXT NOT NULL,
            count INTEGER NOT NULL CHECK (count >= 0),
            detail TEXT NOT NULL
        ) STRICT;
        CREATE INDEX ix_intel_gaps_at ON intel_telemetry_gaps(at);

        CREATE TABLE intel_alerts(
            alert_id TEXT PRIMARY KEY,
            incident_key TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            status INTEGER NOT NULL CHECK (status BETWEEN 0 AND 4),
            severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 4),
            confidence REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
            completeness INTEGER NOT NULL CHECK (completeness BETWEEN 0 AND 2),
            first_observed TEXT NOT NULL,
            last_observed TEXT NOT NULL,
            revision INTEGER NOT NULL CHECK (revision >= 1),
            engine_version TEXT NOT NULL,
            assessment_json TEXT NOT NULL,
            subjects_json TEXT NOT NULL,
            findings_json TEXT NOT NULL
        ) STRICT;
        CREATE INDEX ix_intel_alerts_incident ON intel_alerts(incident_key);
        CREATE INDEX ix_intel_alerts_last ON intel_alerts(last_observed);

        CREATE TABLE intel_alert_findings(
            fingerprint TEXT PRIMARY KEY,
            alert_id TEXT NOT NULL REFERENCES intel_alerts(alert_id) ON DELETE CASCADE,
            rule_id TEXT NOT NULL,
            observed_at TEXT NOT NULL
        ) STRICT;
        CREATE INDEX ix_intel_findings_alert ON intel_alert_findings(alert_id);

        CREATE TABLE intel_alert_events(
            alert_id TEXT NOT NULL REFERENCES intel_alerts(alert_id) ON DELETE CASCADE,
            event_id TEXT NOT NULL REFERENCES intel_events(event_id),
            PRIMARY KEY (alert_id, event_id)
        ) STRICT;
        CREATE INDEX ix_intel_alert_events_event ON intel_alert_events(event_id);

        CREATE TABLE intel_alert_history(
            alert_id TEXT NOT NULL REFERENCES intel_alerts(alert_id) ON DELETE CASCADE,
            revision INTEGER NOT NULL,
            at TEXT NOT NULL,
            actor TEXT NOT NULL,
            change TEXT NOT NULL,
            detail TEXT NOT NULL,
            PRIMARY KEY (alert_id, revision, change)
        ) STRICT;
        """,
    ];
}