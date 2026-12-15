# Detection Pipeline

- Status: Accepted design (M1), 2026-12-15 — **[Planned]**; no stage beyond normalisation exists in code.
  Decision record: ADR-0008. Signatures below are the intended contracts for M6, not yet code.

```mermaid
flowchart LR
  I[1 Ingestion] --> N[2 Normalisation] --> V[3 Validation] --> E[4 Enrichment]
  E --> C[5 Correlation] --> D[6 Detection] --> A[7 Confidence] --> P[8 Evidence]
  P --> L[9 Alert] --> R[10 Response<br/>policy-gated, optional]
```

Principles: every stage is bounded; every rejection or failure is counted and visible; no stage converts
"unknown" into "clean"; a stage failure degrades visibility, it never fabricates results.

| # | Stage | Contract (input → output) | Exists | Failure behaviour |
|---|---|---|---|---|
| 1 | Ingestion | `IEventSource.ReadEventsAsync` → `SensorEvent` stream | Yes (process) | Buffer full → drop + count. Provider stops → recovery (Degraded), then Failed; consumer stop → Stopped (ADR-0016). |
| 2 | Normalisation | `IEventNormalizer<TRaw>` → `SensorEvent?` | Yes | Unrecognised → null (not counted as loss; counted as `ignored` in M6). |
| 3 | Validation | `IEventValidator: ValidationResult Validate(SensorEvent)` | No | Invalid (missing required fields, kind/action mismatch, timestamp in far future, path too long) → rejected, counted per reason, sample retained for diagnostics. Never "repaired" by guessing. |
| 4 | Enrichment | `IEnricher: EnrichedEvent Enrich(SensorEvent)` adds lineage, image signer/hash, path class, user/integrity level | Lineage only | Lookup failure → field marked `Unknown` with reason; event continues. Slow lookups are async-cached with a deadline. |
| 5 | Correlation | `ICorrelator` groups events by process tree + time window into `CorrelationContext` | No | State bounded (LRU per tree); eviction counted; evicted context = reduced confidence, not silence. |
| 6 | Detection | `IDetectionRule: IEnumerable<Finding> Evaluate(EnrichedEvent, CorrelationContext)` | No | Rule exception → rule disabled after N failures, health shows `RuleFaulted`, other rules continue. Per-rule time budget. |
| 7 | Confidence | `IConfidenceAssessor: Assessment Assess(IReadOnlyList<Finding>)` | No | Missing enrichment lowers confidence explicitly; output always includes contributing findings and an explanation string. |
| 8 | Evidence | `IEvidenceStore: EvidenceRef Preserve(Finding, IEnumerable<SensorEvent>)` | No | Store unavailable → alert still raised, marked `EvidenceNotPersisted`; in-memory copy kept bounded. |
| 9 | Alert | `Alert(Id, Severity, Confidence, Explanation, EvidenceRefs, ProcessTree)` | No | Alert sink failure → retry with backoff; local log fallback; never silently discarded. |
| 10 | Response | `IResponsePolicy: ResponseDecision Decide(Alert)` → actions (suspend, terminate, quarantine) | No | Default policy = alert only. Actions require policy opt-in, are audited, reversible where possible (suspend before terminate; quarantine not delete). Action failure reported, never retried destructively. |

## Core types (planned)

- `Finding`: rule id + version, subject `ProcessIdentity`, evidence `EventId`s, severity, base confidence,
  explanation, false-positive notes reference.
- `Assessment`: score 0–100, confidence band, list of findings with weights, missing-context notes.
- Individual findings never become alerts automatically unless the rule is explicitly marked
  high-fidelity (e.g. canary file modified) and that marking is justified in the rule's documentation.

## Performance budget (to be measured in M2 before optimisation)

Stages 2–6 run on a small fixed set of worker tasks reading bounded channels; no per-event allocation
of large objects; enrichment caches bounded; throughput and p99 latency benchmarked per stage.
