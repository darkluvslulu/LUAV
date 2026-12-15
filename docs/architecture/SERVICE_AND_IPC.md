# Service and IPC Security Boundary

- Status: Accepted design (M1); **transport implemented and verified live** 2026-12-15 (ADR-0017). Decision records: ADR-0009, ADR-0010, ADR-0017.

```mermaid
flowchart LR
  subgraph User session
    UI[LUAV.Desktop<br/>Medium IL, user token]
    Other[Any other local process]
  end
  subgraph Session0[Session 0]
    Pipe{{"\\.\pipe\LUAV.Control<br/>DACL: SYSTEM, Admins, INTERACTIVE<br/>deny NETWORK, ANONYMOUS"}}
    Svc[LUAV.Service<br/>LocalSystem]
    Audit[(Audit log<br/>hash-chained)]
  end
  UI -->|request| Pipe
  Other -.->|connect possible, but authZ by token| Pipe
  Pipe --> Svc --> Audit
```

## Service responsibilities

- Hosts sensors, pipeline, storage, quarantine, response. Only process with elevated rights.
- Exposes an **allow-list of commands**; there is no generic "execute", "run script", "read file" or
  "write file at path" command — ever.

## Request handling (every request)

1. **Transport check**: local named pipe only; `PipeOptions.FirstPipeInstance`; max message size 64 KiB;
   max concurrent clients small (e.g. 4); per-client rate limit.
2. **Authenticate**: `GetNamedPipeClientProcessId` → open process → token → user SID, elevation,
   session id; image path; (after code signing exists) Authenticode signer must be LUAV's.
   Impersonation level used only to read identity.
3. **Parse**: length-prefixed UTF-8 JSON, `System.Text.Json` source-generated contracts, no polymorphic
   type names, unknown properties rejected, versioned envelope `{v, id, command, args}`.
4. **Validate**: per-command schema (enums, ranges, string length, ids are GUIDs, no paths accepted
   from clients except in admin scan requests, which are canonicalised and checked for reparse points).
5. **Authorise**: command table maps each command to required role:
   `Read` (any interactive user: status, health, alerts list) · `Operate` (admin: start scan of a path,
   acknowledge alert) · `Administer` (admin + confirmation token: change protection settings,
   restore from quarantine, change response policy).
6. **Execute** with least privilege for the operation (e.g. open files with backup semantics only when
   needed; no follow of junctions).
7. **Audit** every Operate/Administer request and every denial: time, client SID, PID, image, command,
   args hash, result.
8. **Respond** with a typed result; errors are generic to the client (no stack traces), detailed in the
   service log.

Malformed → reject + audit + increment counter; repeated malformed from one client → disconnect.

## Desktop constraints

- Runs as the user, never requests elevation for itself. Admin-only actions are sent to the service,
  which checks the caller's token; the UI may relaunch elevated only as a thin client for consent if
  required — decision deferred (Q4 in ADR-0010).
- Verifies the pipe server is the LUAV service (server PID → service name `LUAV`) before sending.
- Holds no secrets and no persistent privileged state.

## Least privilege for the service

- Start as LocalSystem (needed for kernel ETW providers). M3 investigates running as a virtual service
  account with `SeSystemProfilePrivilege` + Performance Log Users membership; adopt if sensors work.
- Service DACL: only Administrators/SYSTEM can stop/configure.
- Install dir `%ProgramFiles%\LUAV` (admin-write only); data `%ProgramData%\LUAV` (SYSTEM+Admins only).
