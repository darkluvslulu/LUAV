# LUAV — Initial Architecture

> **Superseded** by [ARCHITECTURE.md](ARCHITECTURE.md) (M1). Kept as the M0 snapshot.

- Status: Draft (M0)
- Date: 2026-12-15
- Scope: target architecture. Sections are tagged **[Exists]**, **[Partial]** or **[Planned]**.
  Nothing tagged Planned is implemented.

## 0. Current state (audited 2026-12-15)

| Area | State |
|---|---|
| Domain event model (`SensorEvent`) | [Exists] |
| Sensor contracts (`IEventSource`, `ISensorHealth`) | [Exists] |
| Sensor health / visibility-loss detection | [Exists] — unit tested |
| ETW Kernel-Process provider | [Partial] — builds, unit tested offline; live delivery not verified (needs admin) |
| NT device path conversion | [Exists] — tested against the real OS mapping |
| Process lineage tracker | [Exists] — in-memory only |
| Detection, intelligence, storage, quarantine, service, IPC, UI, Foundry | [Planned] — no code |

## 1. Application architecture

LUAV is split by **privilege**, not by feature:

```
 ┌──────────────────────────┐   authenticated IPC   ┌───────────────────────────────────┐
 │ LUAV.Desktop (user)      │◄────────────────────►│ LUAV.Service (LocalSystem)         │
 │ Avalonia, MVVM, no       │   (named pipe, ACL'd, │  Sensors → Pipeline → Engine       │
 │ privileged operations    │    versioned schema)  │  Storage, Quarantine, Self-defence │
 └──────────────────────────┘                       └───────────────────────────────────┘
                                                              ▲
                                     LUAV.Foundry (dev-time only, never shipped in the service)
```

- **Service** owns every privileged operation: ETW sessions, quarantine, remediation, file scanning of
  protected locations, configuration that affects protection.
- **Desktop** is a view and a requester. It can be killed without any loss of protection.
- **Engine libraries** (Domain, Core, Detection, Intelligence…) are plain .NET libraries with no Windows
  or UI dependencies so they can be tested and benchmarked in isolation.

## 2. Detection engine architecture [Planned]

Two paths feeding one verdict model:

1. **Static (on-demand / on-access-ish):** file → hash (SHA-256) → trust (Authenticode, catalog) →
   reputation cache → PE/script/archive analysers → YARA-X rules → `Finding`s.
2. **Behavioural (streaming):** normalised events → lineage/context enrichment → rules over event
   sequences → `Finding`s.

Every `Finding` carries: rule id + version, evidence references (event ids / file hash / offsets),
confidence, severity, and a human-readable explanation. A finding is **not** a verdict.
**Verdicts** are produced by Intelligence (§7) from aggregated findings. The engine never returns a
verdict without evidence references.

## 3. Sensor architecture [Partial]

```
 Provider (ETW, EventLog, FileSystem, …) ──normalise──► SensorEvent ──► bounded channel ──► Pipeline
         │                                                                     │
         └──────────────────── ISensorHealth (state, counts, drops, reason) ───┘
```

- Providers implement `IEventSource` + `ISensorHealth`; engine code references only contracts. [Exists]
- Health states (M0 snapshot; superseded in M4 by ADR-0016): Unknown, Unavailable, Starting, Healthy, Stale, Faulted.
  Current: Unknown, Starting, Healthy, Degraded, Unavailable, Failed, Stopped. [Exists]
- Back-pressure: bounded channels; drops counted and surfaced, never silent. [Exists for ETW process]
- Gated providers (WESP, ETW-TI) are separate implementations that report `Unavailable` with the
  eligibility reason. They are **not** stubs that pretend to work. [Planned]
- Planned providers, in order: Kernel-Process (done), Kernel-File, Kernel-Registry, Kernel-Network /
  TCPIP, Windows Event Log (Security 4688/4624, Sysmon if installed, Defender operational log),
  WMI/Service/Task change detection.
- **Known gap:** ETW-level buffer loss (`EventsLost`) is not yet captured; only LUAV-side drops are.

## 4. Windows service architecture [Planned]

- .NET Worker Service hosted as a Windows service (`Microsoft.Extensions.Hosting.WindowsServices`).
- Runs as LocalSystem initially (ETW kernel providers need admin); evaluate a dedicated virtual service
  account + `SeSystemProfilePrivilege` later to reduce privilege.
- Components are hosted services with explicit start order: Storage → Sensors → Pipeline → Engine → IPC.
- Self-defence without PPL (§ risk register): service DACL hardened (deny stop/config to non-admins),
  binaries in `%ProgramFiles%` with restrictive ACLs, integrity checks of own binaries at start,
  watchdog for sensor/session tampering. Honest limitation: an administrator can stop it.
- Crash policy: service recovery actions + Foundry/ops telemetry; on restart, report a visibility gap
  for the downtime window.

## 5. IPC security [Planned]

- Transport: named pipe, local only (`PipeOptions.CurrentUserOnly` is not sufficient for a SYSTEM
  server; use an explicit `PipeSecurity` DACL: SYSTEM + Administrators full, Interactive users
  read/write, deny Network and Anonymous).
- Server authenticates the client via `GetNamedPipeClientProcessId` → token → user SID and image path
  + Authenticode signer (once code signing exists). Privileged requests additionally require the caller
  to be an administrator.
- Messages: versioned, length-prefixed, size-capped JSON with source-generated `System.Text.Json`
  contracts in `LUAV.Contracts`. Strict validation, no polymorphic deserialisation, no type names.
- Every state-changing request is audited (who, what, result) to the evidence store.
- Pipe name squatting: server creates the pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE`; client verifies
  the server process is the LUAV service (PID → service name).

## 6. Storage and evidence handling [Planned]

- SQLite (`Microsoft.Data.Sqlite`) under `%ProgramData%\LUAV\` with an ACL of SYSTEM + Administrators.
- Separate stores: **events** (rolling, size-capped, WAL), **findings/verdicts** (retained),
  **audit log** (append-only, hash-chained so tampering is detectable), **config**.
- Evidence records reference events by id; events referenced by a finding are pinned from roll-off.
- Writes batched from the pipeline; never on the ETW callback thread.

## 7. Threat intelligence [Planned]

- Local first: hash allow/deny lists, signer trust, YARA-X rule packs, all versioned and signed.
- Optional cloud reputation is a pluggable `IReputationSource` with explicit privacy disclosure,
  timeouts and offline behaviour; absence of a cloud answer is "unknown", never "clean".
- Intelligence correlates findings per process tree / time window into a scored incident with
  confidence and an explanation listing each contributing finding.

## 8. Behavioural analysis [Planned, foundations exist]

- Built on `ProcessLineageTracker` [Exists] plus per-process context (signer, path class, user,
  integrity level).
- Rules are data (declarative, versioned), evaluated over normalised events; each rule has documented
  false-positive conditions and test fixtures.
- Ransomware module combines canaries, rename/write rates, entropy deltas, format validation,
  shadow-copy/recovery interference and lineage — never entropy alone.

## 9. Quarantine [Planned]

- Service-only. File moved to `%ProgramData%\LUAV\Quarantine`, content encrypted (DPAPI machine scope)
  and stored with original path, ACL, hash and finding id.
- Restore is admin-only, re-scans before restore, and is audited.
- Process containment is graduated: alert → suspend → terminate; each step evidence-gated and logged.

## 10. LUAV Foundry [Planned]

Dev-time tool, separate executable, not referenced by product code. Records separate outcomes:
`Built`, `TestsPassed`, `Started`, `RuntimeHealthy`, `ProtectionCapable` (sensor health from the running
service via IPC). Stores history in its own SQLite DB; keeps last-known-good build; runs
BenchmarkDotNet suites and compares to baselines.

## 11. Desktop UI [Planned]

Avalonia 12.x (latest stable observed: 12.2.1 — compatibility with net10.0 to be verified by a spike),
MVVM. Every screen is bound to state obtained over IPC; when the service is unreachable the UI says so.
Unavailable capabilities are shown as unavailable with the reason from `SensorHealthReport`.

## 12. Testing and validation

- [Exists] xUnit unit tests (26), GitHub Actions Windows CI, NuGet vulnerability audit, analysers as errors.
- [Planned] Integration tests requiring admin (ETW live) run in an elevated CI job or VM, tagged separately.
- [Planned] Detection regression corpus: harmless fixtures, EICAR, synthetic behaviour scripts; malware
  only in disposable VMs, never on the dev host or in CI.
- [Planned] False-positive corpus: clean software installs, build workloads, games, backup tools.
- [Planned] BenchmarkDotNet for normaliser, lineage, rule evaluation; idle CPU/memory measured on the
  running service.
