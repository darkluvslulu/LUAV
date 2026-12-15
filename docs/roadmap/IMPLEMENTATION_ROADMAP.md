# LUAV — Implementation Roadmap

- Status: Draft (M0), 2026-12-15. Milestones are ordered by dependency; each ends with build, tests,
  analysers, dependency audit and an honest status report. Exit criteria are evidence, not intent.

Note: work labelled "milestones 1–3" in the early git history (foundation, ETW process sensor, lineage)
pre-dates this roadmap and is captured as the **M0 baseline** below.

## M0 baseline — Done (verified 2026-12-15)

Foundation build policy, CI, sensor contracts, health monitor, ETW Kernel-Process provider, path
conversion, lineage tracker, 26 passing unit tests, CI green on GitHub.
**Not verified:** live ETW delivery (needs elevated run).

## M1 — Sensor reliability and supply-chain hygiene

- Verify live ETW delivery (elevated probe + admin integration test).
- Capture ETW `EventsLost`; stale-session cleanup on start.
- Closed vocabulary for `SensorEvent.Action`.
- NuGet lock files + locked restore; SHA-pinned Actions; Dependabot.
- Split tests into unit vs Windows/admin integration.
- Exit: live events observed and recorded; loss/drop counters visible; CI reproducible.

## M2 — Measurement before features

- BenchmarkDotNet project for normaliser, lineage, health monitor.
- Resource sampler (CPU/RAM/IO) for the probe/service process; baseline recorded.
- Exit: published baseline numbers; R14/R15 resolved by data.

## M3 — Service and secure IPC

- `LUAV.Service` (Windows service), `LUAV.Contracts`, named-pipe server with DACL + client
  authentication, audit log, `LUAV.Storage` (SQLite) for events/audit.
- Security review of IPC (threat model T1, T2, T6, T11).
- Exit: service installs/runs, reports sensor health over IPC; IPC negative tests (unauthorised client,
  oversized message, malformed JSON) pass.

## M4 — Static detection v1

- SHA-256 hashing, Authenticode/catalog verification, PE header parsing, EICAR detection,
  YARA-X spike → integration, on-demand scan via IPC, size/time limits, fuzzing of parsers.
- Exit: EICAR and fixture corpus detected; clean corpus produces zero findings.

## M5 — Desktop UI v1

- Avalonia spike (net10.0 compatibility), then Overview + Protection + Scanning bound to real IPC state.
- Exit: every control works or is visibly unavailable; UI survives service stop.

## M6 — Behavioural rules v1 and Intelligence

- More sensors (file, registry, network, event log), rule format, findings/verdict model with evidence
  and explanation, first lineage rules (Office → script host etc.) with FP corpus.

## M7 — Quarantine and graduated response

## M8 — Ransomware defence (multi-signal), FP measurement on clean workloads

## M9 — Foundry v1 (build/test/run/health/benchmark history, last-known-good)

Later: network/web protection, threat intel feeds, exploit/integrity monitoring, WSL research,
signing and MVI eligibility work.
