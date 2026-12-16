# ADR-0021: Intelligence and behavioural correlation engine

* Status: Accepted
* Date: 2026-12-16
* Milestone: M6

## Context

M4 delivers normalized process, image-load, file, registry and network events; M5 delivers evidence-backed static
inspection results. Nothing yet connected them. M6 requires correlation of those real signals into explainable,
persisted, de-duplicated alerts with timelines, while honestly reporting incomplete telemetry and never enforcing.

## Decision

1. **One new project, `LUAV.Intelligence`** (net10.0, platform-neutral), referencing `LUAV.Detection` (and through it
   Core, Domain, Sensor.Contracts). It has no ETW, SQLite, Avalonia or logging dependency: diagnostics leave through a
   callback, persistence through `IIntelligenceStore`. The suggested split into five projects was rejected as
   fragmentation: the parts share internal state and have no separate consumers.
2. **Domain records** (`IntelAlert`, `BehaviourFinding`, `IntelEvidence`, `RiskAssessment`, `TimelineEntry`,
   `TelemetryGap`, …) live in `LUAV.Domain/Intelligence`. **`IIntelligenceStore` lives in `LUAV.Core`** with the other
   store interfaces (ADR-0014); `SqliteIntelligenceStore` implements it in `LUAV.Storage` (schema v3).
3. **Single-threaded core, asynchronous host.** `IntelligenceCore` is deterministic and synchronous (sequencer → process
   graph → file intelligence → rules → correlator), which makes every scenario reproducible. `IntelligenceEngine` hosts
   it with bounded channels: sensors call `Offer` (never blocks; a full queue counts a drop that becomes a telemetry
   gap); M5 inspections run on a separate worker so static analysis never blocks ingestion.
4. **Ordering:** events are held for a 2 s reorder window and released in source-time order; later arrivals are flagged
   *late*, processed, and recorded as a gap. De-duplication by event id and by an occurrence fingerprint.
5. **Process identity:** only process events carry instance identity; other events are attributed to the instance alive
   for that PID at the event's source time, or to an explicitly *uncertain* inferred instance. Parent links are made only
   to an observed start — never guessed.
6. **File identity:** an M5 result is used only while no create/write/rename/delete of that path has been observed since
   the inspection started; path equality alone never carries a verdict across a change.
7. **Risk assessment keeps factors separate** (severity, confidence, evidence count, independent groups, reliability,
   completeness, impact). Findings in one independence group count once; derived findings share their source's group;
   weak findings count at half and never alert alone; confidence is capped at 0.95 and labelled as not calibrated; a valid
   signature scales confidence by 0.8 only when no flagged-content finding exists; missing telemetry lowers completeness,
   never confidence, and is never read as safety.
8. **Alerts** are keyed by incident (ancestry-aware), de-duplicated by finding fingerprint in memory and in the store
   (fingerprint primary key), revised with optimistic revision numbers and an append-only history. Process exit never
   closes an alert. Retention: closed alerts and unreferenced records older than 30 days are pruned daily.
9. **No enforcement.** M6 never blocks, suspends, kills or changes Windows settings.

## Consequences

* The engine runs inside the service with real sensors; alerts persist but the desktop does not show them yet.
* Rules are code (versioned, with descriptors and fixtures), not a rule language; a rule DSL is deferred until the set grows.
* Inferred instances and late events are visible in evidence and completeness rather than hidden.
* The 30-day retention and the bounded caps (50k processes, 50k recent events, 5k incidents, 16,384-event queue) are
  engineering choices, not measured optima.
