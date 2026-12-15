# LUAV — Initial Threat Model

- Status: Draft (M0), 2026-12-15. Method: STRIDE over the planned architecture.
- Most components below are **planned**; the model exists so they are designed against it.

## Assets

1. Integrity of detection (sensors, rules, verdicts) — an attacker wants LUAV blind or wrong.
2. The privileged service (SYSTEM) — an attacker wants to use it to escalate.
3. Quarantined content and evidence/audit records.
4. User privacy: event data contains paths, command lines, user names.
5. Update and rule-pack channel.

## Trust boundaries

| # | Boundary | From → To |
|---|---|---|
| B1 | Kernel/ETW → service | Windows providers → LUAV.Service |
| B2 | User session → service | LUAV.Desktop / any local process → named pipe |
| B3 | Disk → service | Files being scanned (attacker-controlled content) → parsers |
| B4 | Network → service | Rule/intel/update downloads → service |
| B5 | Admin → service | Local administrators (can always stop LUAV without PPL) |

## Threats and planned mitigations

| ID | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|
| T1 | Spoofing | Malicious process connects to the pipe pretending to be the UI | Pipe DACL; client PID→token→SID check; admin required for privileged ops; signer check once code-signed | Planned |
| T2 | Spoofing | Malicious process creates the pipe first (squatting) and the UI talks to it | `FIRST_PIPE_INSTANCE`; UI verifies server PID is the LUAV service | Planned |
| T3 | Tampering | Attacker stops/blinds ETW sessions (`logman stop`, provider disable) | Health monitor reports Stale/Faulted [exists]; watchdog restarts sessions; gap recorded | Partial |
| T4 | Tampering | Event flood to force drops and hide activity | Bounded queues with drop counts [exists]; drops raise visibility alert | Partial |
| T5 | Tampering | Modify LUAV binaries/config/rules | ProgramFiles/ProgramData ACLs; hash-chained audit log; signed rule packs | Planned |
| T6 | Repudiation | Admin action via UI denied later | Audit log of every state-changing request | Planned |
| T7 | Info disclosure | Event DB read by non-admin | ProgramData ACL: SYSTEM + Administrators only | Planned |
| T8 | Info disclosure | Quarantined malware re-executed or read | Encrypted at rest (DPAPI machine), no execute ACL | Planned |
| T9 | DoS | Malformed file crashes parser in the service | Parsers fuzzed; size/time limits; parse in isolated low-privilege worker process (to evaluate) | Planned |
| T10 | DoS | Pathological files cause CPU exhaustion | Per-scan time budget; cancellation; scanning at low priority | Planned |
| T11 | Elevation | IPC request used to delete/move arbitrary files as SYSTEM (classic AV LPE) | No path-taking privileged ops from non-admins; open by handle, reject reparse points/junctions, check final path | Planned |
| T12 | Elevation | DLL planting into service directory | Install only to ACL'd ProgramFiles; no loading from CWD/user paths | Planned |
| T13 | Elevation | Quarantine restore to attacker-chosen location | Restore only to the recorded original path; admin only | Planned |
| T14 | Tampering | Malicious update / rule pack | Signed artefacts, pinned keys, version monotonicity | Planned |
| T15 | Supply chain | Compromised NuGet dependency in a SYSTEM process | Minimal deps, central versions, NuGet audit [exists], lock files, SHA-pinned Actions (todo) | Partial |

## Out of scope / accepted for now

- A local administrator or kernel-level attacker can disable LUAV. Without PPL/ELAM (restricted), this
  cannot be prevented, only detected after the fact where possible. Stated honestly in product UI.
- Physical access attacks.
