# LUAV — Technical Risk Register

- Status: Draft (M0), 2026-12-15
- Evidence labels: **F** = confirmed fact (observed in this repo/environment), **K** = established public
  knowledge, current at the time of writing but **should be re-verified** against Microsoft's current
  documentation before decisions depend on it, **A** = assumption, **V** = requires verification.
- Likelihood/Impact: L/M/H.

| ID | Risk | Evidence | L | I | Mitigation / response | Owner action |
|---|---|---|---|---|---|---|
| R1 | Kernel ETW providers need admin; non-elevated runs see nothing | F (probe returns Unavailable when not elevated) | H | M | Run sensors in service as SYSTEM; report Unavailable otherwise | Done for process sensor |
| R2 | Live ETW delivery not yet verified on this host | F | M | H | Run probe elevated; add admin integration tests in VM/CI | **V** — next |
| R3 | ETW drops events under load (buffer loss), invisible to LUAV today | K / F (not measured) | M | H | Capture `EventsLost` from session; size buffers; benchmark | M1 |
| R4 | Orphaned ETW sessions after crash (sessions are a limited system resource) | K | M | M | Stable session name; stop stale session on start | M1 |
| R5 | **MVI membership** needed for ELAM signing and AM-PPL; requires an established, independently tested AV product | K | H | H | Do not depend on it; document as future eligibility goal | **V** current criteria |
| R6 | **WESP / Windows Security Center registration** restricted to approved vendors (MVI) | K / A | H | M | No registration; LUAV runs alongside Defender, never disables it | **V** |
| R7 | **ETW Threat-Intelligence** provider only consumable by AM-PPL processes | K | H | M | Separate gated provider reporting Unavailable; core works without it | Design done |
| R8 | **ELAM driver** requires Microsoft signing via MVI | K | H | L | Not planned | — |
| R9 | **Kernel drivers** require EV certificate + Microsoft attestation/WHCP signing; HVCI rejects incompatible drivers | K | H | H | No kernel driver; user-mode only. Any research driver stays in an isolated test-signing VM | — |
| R10 | VBS/HVCI on by default on Windows 11 constrains drivers and some memory techniques | K | H | L | User-mode design is unaffected; never require disabling them | — |
| R11 | **Code signing** (Artifact Signing / Authenticode) needed for SmartScreen reputation, service integrity checks and client verification in IPC | K / A | H | M | Evaluate signing service eligibility and cost | **V** |
| R12 | Privileged service becomes an LPE vector (path-based ops, IPC parsing) | K (common AV bug class) | M | H | Threat model T1/T2/T11–T13; fuzz IPC; security review per milestone | M3 |
| R13 | Without PPL, admin-level malware can kill LUAV | K | H | H | Detect & report tampering; be explicit in UI; do not overclaim | Accepted |
| R14 | Idle CPU < 0.5% / RAM < 150 MB targets unmeasured | F (no benchmarks yet) | M | M | Add BenchmarkDotNet + service resource sampling before optimising | M2 |
| R15 | Per-event lock in `SensorHealthMonitor.RecordEvent` may become a hotspot at high event rates | A | M | L | Benchmark; switch to `Interlocked` if measured | M2 |
| R16 | False positives from behavioural/ransomware rules | K | H | H | FP corpus of clean workloads; rule-level FP documentation; graduated response | Ongoing |
| R17 | Telemetry loss undetected (provider silently stops) | F (stale detection exists, unit-tested) | M | H | Health monitor + watchdog; surface in UI | Partial |
| R18 | TraceEvent pulls transitive deps (Newtonsoft.Json, Diagnostics.NETCore.Client, Extensions.*) into a SYSTEM process | F (`dotnet list package --include-transitive`) | M | M | Keep audited; evaluate trimming or minimal P/Invoke ETW consumer later | Review |
| R19 | GitHub Actions referenced by tag, not commit SHA; no Dependabot/renovate | F (`ci.yml`) | M | M | Pin to SHAs; enable Dependabot for nuget + actions | M1 |
| R20 | No NuGet lock files → non-reproducible restores | F | M | M | `RestorePackagesWithLockFile` + locked mode in CI | M1 |
| R21 | Avalonia 12.x on net10.0: compatibility assumed, not tested | F (12.2.1 latest stable on NuGet) / A | L | M | Spike before UI milestone | **V** |
| R22 | xUnit v2 in use; v3 is the current major | K | L | L | Migrate when convenient | Backlog |
| R23 | Public repository: rules/thresholds visible to attackers | F (repo is public) | M | M | Accept for engine; consider keeping rule packs/thresholds in a separate private repo | **Decision needed** |
| R24 | Parsing hostile files (PE, archives, scripts) in a SYSTEM process | K | M | H | Limits, fuzzing, consider sandboxed low-privilege scan worker | M4 |
| R25 | YARA-X .NET integration: no official managed binding known; requires native interop (C API) | A | M | M | Spike: build/consume YARA-X C API; check licence (BSD-3) | **V** |
