# ADR-0009: Privileged service architecture

- Status: Accepted (design); implementation M3
- Date: 2026-12-15
- Details: docs/architecture/SERVICE_AND_IPC.md

## Decision
- One Windows service `LUAV` (.NET Worker, `Microsoft.Extensions.Hosting.WindowsServices`) hosts sensors,
  pipeline, storage, quarantine and response. It is the only privileged LUAV process.
- Starts as LocalSystem (kernel ETW requirement); M3 evaluates a virtual service account with
  `SeSystemProfilePrivilege`.
- Hardened service DACL; install/data directories ACL'd to SYSTEM/Administrators.
- Restart: service recovery actions; downtime recorded as a visibility gap.

## Alternatives
Splitting into several services (sensor host, scanner) — deferred until a parser-isolation need is shown
(INITIAL_THREAT_MODEL T9/T24: a low-privilege scan worker may be added in M4).

## Consequences
Single point of failure; mitigated by recovery actions and honest gap reporting. Admins can stop it (no PPL).
