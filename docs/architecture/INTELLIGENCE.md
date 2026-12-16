# LUAV Intelligence (M6)

Correlates real M4 telemetry and M5 inspection results into explainable, persisted alerts. It does **not** block,
contain or kill anything. Decision record: [ADR-0021](../decisions/ADR-0021-intelligence-correlation-engine.md).

```mermaid
flowchart TD
  S[M4 sensors] -- Offer, non-blocking --> Q[bounded queue 16,384]
  Q --> SEQ[EventSequencer: dedupe, 2 s reorder, gaps]
  SEQ --> G[ProcessGraph: instances, lineage]
  SEQ --> F[FileIntelligence: path state, M5 validity]
  G & F --> R[Behaviour rules]
  F -- inspection requests --> W[M5 inspection worker] -- results --> F
  R --> C[AlertCorrelator: incidents, fingerprints]
  L[TelemetryLedger: drops, loss, restarts, late] --> A
  C --> A[RiskAssessor] --> DB[(SQLite v3: alerts, findings, events, history, gaps)]
```

## Inputs and integrity

| Concern | Behaviour |
|---|---|
| Source vs ingest time | Both kept (`Timestamp`, `ReceivedAt`); timelines use source time and mark late or received-only timing. |
| Out of order | Held 2 s and released by source time; later arrivals processed, flagged *late*, recorded as a gap. |
| Duplicates | Refused by event id and by fingerprint (`action`, pid, sequence, time, subject); counted. |
| Sequence gaps / restarts | Recorded per source. Gaps include events the sensor filtered, so they are informational, not loss. |
| Loss | Sensor `Dropped`/`Lost` deltas, intelligence queue drops, a sensor not delivering, rule failures → gaps. |
| Completeness | Per alert window: *Unavailable* (needed sensor down), *Degraded* (needed kind never seen, or loss recorded), else *Complete*. Open alerts are revised if loss is learned later. |

## Process lineage

Instance key `pid#seq` (or `pid@start`); PIDs are never treated as identity. Parent links only to an observed start that
precedes the child (50 ms skew). Activity for an unseen PID creates an **uncertain** instance (`pid?n`), never a guessed
parent. Exited instances are kept (bounded, exited evicted first, alerted instances pinned). Queries: ancestors (depth
32), descendants, siblings, image history, files, modules, remotes, findings.

## Rules (v1)

| Id | Fires on | Confidence | Main false-positive risk |
|---|---|---|---|
| `execution.flagged-image` | start of an image M5 rated Suspicious/Malicious (still valid) | 0.55 / 0.85, +0.10 if another instance wrote it ≤10 min before | in-house unsigned tools |
| `execution.user-writable-location` | start from Temp, Downloads, Public, Roaming… | 0.20, weak | portable apps, updaters |
| `lineage.unusual-parent` | Office → shell/LOLBin; browser → script host (observed parent only) | 0.70 / 0.55 | macros and add-ins doing admin work |
| `module.flagged-load` | load of a module M5 rated Suspicious/Malicious | 0.50 / 0.80 | developer DLLs |
| `script.unusual-context` | encoded/hidden/download command lines, mshta remote/inline, scripts in user folders | 0.40 + 0.15 per extra indicator (≤0.8); encoded alone is weak | admin scripts; **command line only, no script content** |
| `registry.persistence` | Run/RunOnce, policy Run, Winlogon Shell/Userinit, IFEO Debugger, service ImagePath | 0.50 complete path, 0.35 partial; weak when written from Program Files/System32 | installers |
| `network.process-correlation` | connection from an instance with a non-weak finding or flagged image; listed indicator IP | 0.50 (shares the source finding's group); 0.70 listed; repeats weak | **IP:port only — no DNS, no TLS** |
| `file.mass-change` | ≥50 extension-changing renames, or ≥500 writes across ≥10 folders in 60 s | 0.30, weak | backup, sync, compression, builds; **no entropy** |
| `chain.multi-stage` | ≥3 independent groups, or ≥2 with one non-weak, in one incident | combined | correlated benign activity |

Ransomware (M9) seams exist but are not implemented: `ICanaryObserver`, `IFormatValidator`.

## Risk assessment

Confidence = 1 − Π(1 − cᵍ) over independence groups (strongest finding per group; weak findings at half), capped at
0.95. Two or more independent non-weak groups raise severity one step (max High). A valid signature multiplies confidence
by 0.8 unless a flagged-content finding exists. Telemetry completeness is reported beside confidence and never changes
it. **Confidence values are heuristic weights, not calibrated probabilities;** calibration needs a labelled corpus.

## Alerts, evidence, timeline

Evidence is typed (`Event`, `Inspection`, `Process`, `TelemetryGap`) and labelled *observed*, *correlated*,
*conclusion* or *hypothesis*; every Event/Inspection reference resolves to a stored row (`ResolvesAsync`, tested).
Alerts: New → Open → Investigating → Resolved/Dismissed (reopen allowed), optimistic revisions, append-only history,
duplicate prevention by finding fingerprint. Timelines by alert, incident, process, SHA-256 or time range merge events,
inspections and alert history in source-time order with timing quality.

## Measured (this PC, synthetic, Release)

| Measure | Value |
|---|---|
| Ingest → rules throughput (probe, 100k ordinary events) | ≈99,000 events/s, ≈8 µs/event |
| BenchmarkDotNet `Ingest1000` | 1.45 ms per 1,000 events, 2.9 MB allocated |
| Suspicious pair → alert | 21.6 µs |
| Ancestors (capped walk of 32) | 0.96 µs |
| SQLite alert write (incl. events, processes, history) | ≈2 ms |
| Scenario set | 20/20, 0 false positives, 0 missed (fixture set only) |

## Limits

No DNS or TLS visibility; script content is not visible (command line only); no Event Log provider; the desktop does
not show alerts yet; confidence is uncalibrated; synthetic scenarios do not measure real-world detection or false-positive
rates; detection of threats needing restricted capabilities (injection, LSASS access) is out of scope (ADR-0004).
