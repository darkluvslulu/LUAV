# LUAV Implementation Roadmap

- Status: Accepted (M1), updated M2, 2026-12-15.
- Every milestone ends with: build (warnings as errors), all tests, analysers, formatting, dependency
  audit (`dotnet run --project tools/LUAV.Foundry -- verify`), updated docs/ADRs, and a report listing what
  was **verified** vs **not verified**. A criterion that could not be checked is reported as open, not met.
- **Renumbering note (M2):** the project owner's M2 instruction ("Solution foundation and engineering
  infrastructure") replaced the previously planned "M2 Verification baseline". Its unfinished items moved
  into M3 (live ETW, supply chain) and M3b (measurement). Later milestone numbers are unchanged.
- **Renumbering note (M3/M4):** the owner's M3 instruction was **Foundry** (planned here as M9) and M4 is
  **Windows telemetry / standard ETW**. The service IPC and installation work below (formerly "M3") is still
  required before the desktop can show real state; it is kept below as "Service IPC and installation".

```mermaid
flowchart LR
  M0[M0 Discovery ✔] --> M1[M1 Architecture ✔] --> M2[M2 Foundation ✔]
  M2 --> M3[M3 Service IPC + verification]
  M3 --> M3b[M3b Measurement]
  M3 --> M4[M4 Static detection]
  M3 --> M5[M5 Desktop UI over IPC]
  M4 --> M6[M6 Pipeline + behaviour]
  M6 --> M7[M7 Quarantine + response]
  M6 --> M8[M8 Ransomware]
  M3 --> M9[M9 Foundry runtime checks]
```

## Prerequisites (outside the code)

| ID | Prerequisite | Needed by | Owner |
|---|---|---|---|
| P1 | Elevated run of `tools/LUAV.Probe` (or the service) to verify live ETW | M3 | Project owner |
| P2 | Disposable Windows 11 VM (Hyper-V) with snapshot, for admin/integration/security tests | M3+ | Project owner |
| P3 | Decision: keep detection rules/thresholds public or in a private repo (risk R23) | M4/M6 | Project owner |
| P4 | Code-signing route (Artifact Signing / certificate) and budget (risk R11) | M3 (client verification), release | Project owner |
| P5 | Elevated CI runner or VM runner for `RequiresAdmin` tests | M3 | Project owner |

## Completed

### M0 — Discovery ✔ (2026-12-15)
Environment and repo audit, initial architecture, risk register, ADR structure.

### M1 — Architecture and threat model ✔ (2026-12-15)
Authoritative architecture, dependency map with enforced architecture tests, sensor contracts v1,
pipeline/service/IPC design, attack-technique threat model, ADRs 0005–0013.

### M2 — Solution foundation ✔ (2026-12-15)
Projects: Contracts, Detection, Storage, Windows, Service, Desktop, tools/LUAV.Foundry; tests split into
Unit and Windows (xUnit v3 / Microsoft Testing Platform). Result/error model, validated domain entities,
health aggregation, sensor registry with honest unavailable descriptors, SQLite storage with migrations,
integrity check and hash-chained audit log, service host (DI, Serilog, validated options), Avalonia shell,
Foundry quality gates used by CI. ADR-0014.
**Not verified:** live ETW delivery (P1); service installed as a Windows service (only run as a console host).

### M3 — Foundry v1 ✔ (2026-12-15)
Verification cycle: content-hash change detection, project-graph affected set, incremental build with
per-project error capture, xUnit XML test results with categories, service launch with identity-checked health
report, CPU/memory/I/O sampling, regression detection, last-known-good preservation, JSON records, HTML
dashboard, watch mode. ADR-0015, `docs/development/FOUNDRY.md`.
**Not implemented:** graceful-stop verification, desktop runtime check, leak/hang detection, end-to-end
security validation (EICAR through the service, quarantine, ransomware fixtures).

## Planned

### Service IPC, installation and verification (formerly M3)
- Live ETW verification (P1), recorded in an ADR-0002 amendment.
- Install/uninstall as a Windows service with hardened service DACL and `%ProgramData%\LUAV` ACLs.
- Named-pipe server per SERVICE_AND_IPC.md: DACL, client token authentication, allow-listed commands
  (`GetHealth`, `GetSensors` first), audit of denials; desktop client shows real health.
- Supply chain: NuGet lock files + locked restore; Actions pinned by SHA; Dependabot.
- `RequiresAdmin` test category, skipped with a visible reason when not elevated.


**Acceptance criteria**
1. Service installs, starts, stops via `sc`; runs sensors; survives sensor failure (reports Faulted).
2. IPC negative tests pass: non-interactive/network caller denied; oversize, malformed, unknown-command,
   unknown-property requests rejected and audited.
3. Audit chain verification detects a modified row (test).
4. Pipe-squatting test: client refuses a server that is not the LUAV service.
5. Idle service CPU and private bytes measured and recorded (no target enforced yet).
6. Security review notes for T1, T2, T6, T11 recorded.
7. Elevated run shows ≥1 real `ProcessStart` with resolved `C:\` path and lineage, sensor Healthy — or an ADR records why not.
8. CI restore uses lock files; all Actions pinned to commit SHAs; Dependabot config present.

### M3b — Measurement before features
- `bench/LUAV.Benchmarks` (BenchmarkDotNet): normaliser, lineage tracker, health monitor, event validator.
- Stress harness in VM: N process starts/s; record where drops or ETW loss begin.
- Idle CPU / private bytes / disk I/O of the service sampled over 1 h; recorded as the baseline.
- Code coverage on Microsoft Testing Platform re-established.

**Acceptance criteria:** benchmark and resource baselines committed; no performance claim without them.
### Static detection v1 (formerly M4)
- SHA-256, Authenticode/catalog verification, PE parsing (bounded), EICAR, YARA-X spike → integration
  (ADR required), on-demand scan command (Operate role), parser limits, fuzzing.

**Acceptance criteria**
1. EICAR (file and in a zip) detected; findings carry evidence (hash, rule id).
2. Clean corpus (≥1,000 files from a fresh Windows install + common apps) → 0 malicious findings.
3. Fuzzing campaign for PE parser runs ≥1 h without crash; limits enforced (size/time).
4. Scan of a path containing a junction does not follow it into protected locations.

### M5 — Desktop UI v1
- Avalonia spike (ADR-0006 verification), then Overview, Protection, Scanning bound to IPC.

**Acceptance criteria**
1. Spike report: net10.0 build, Windows 11 blur, memory footprint, screen reader smoke test.
2. Every visible control performs a real IPC action or is rendered disabled with a reason.
3. Stopping the service makes the UI show "Service unavailable" within 5 s; no stale "Protected" state.
4. ViewModel unit tests with a fake `IProtectionClient`.

### M6 — Detection pipeline and behaviour v1
- Validation, enrichment (signer, path class), correlation, first rule set (Office/browser → script host,
  LOLBin patterns, recovery interference), findings/assessment/alerts, evidence pinning.
- More providers: Kernel-File, Kernel-Registry, Event Log (4688 command lines, 7045, 1102).

**Acceptance criteria**
1. Each rule has fixture tests (fires) and FP tests (does not fire on corpus).
2. Every alert lists contributing findings and evidence event ids that exist in storage.
3. Rule exception isolation test: a throwing rule is disabled, others continue, health shows it.
4. Per-stage throughput/latency benchmarks recorded.

### M7 — Quarantine and graduated response
Encrypted quarantine, admin-only audited restore, suspend → terminate policy (default off).
**Acceptance:** quarantine/restore round-trip preserves hash and ACL; response off by default; every
action audited; restore refuses changed destination.

### M8 — Ransomware defence
Canaries, rate/rename patterns, format validation, entropy deltas, recovery-interference signals.
**Acceptance:** benign encryptor simulator detected before N% of corpus modified (N recorded, not
promised); FP rate measured on build/sync/backup workloads and published.

### M9 — Foundry v2 (runtime security validation)
Build/test/start/runtime-health/protection-capability recorded as separate outcomes; history;
last-known-good; benchmark regression comparison.
**Acceptance:** a deliberately broken sensor produces "Built ✔, Tests ✔, Started ✔, Protection ✘".

## Later
Network/web protection, threat-intel feeds, memory scanning research, exploit/integrity monitoring,
WSL visibility research, signing + MVI eligibility.
