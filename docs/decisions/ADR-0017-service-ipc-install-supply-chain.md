# ADR-0017: Control pipe transport, service installation and supply-chain locking

- Status: Accepted
- Date: 2026-12-15
- Implements: ADR-0009 (service architecture), ADR-0010 (IPC). Amends: SERVICE_AND_IPC.md status.

## Context

The desktop could not show real state: the IPC message format existed (M2) but no transport, the service had
only run as a console app, and CI restored floating package versions with tag-pinned Actions.

## Decision

### Control pipe (`\\.\pipe\LUAV.Control`)

- **Server** (`LUAV.Service/Ipc/ControlPipeServer`): protected DACL (NETWORK and ANONYMOUS denied; SYSTEM and
  Administrators full; INTERACTIVE read/write without CreateNewInstance; the creating account full).
  First instance created with `FIRST_PIPE_INSTANCE`; the next listening instance is created before a
  connection is handled, so the name is never unowned. At most 4 concurrent clients, 64 KiB messages,
  5 s per request, 64 requests per connection, disconnect after 3 rejected requests.
- **Framing**: 4-byte little-endian length + UTF-8 JSON; the length is checked before allocation.
- **Caller identity** from the kernel only: `GetNamedPipeClientProcessId`, identification-level impersonation
  to read the token (user SID, INTERACTIVE/NETWORK, elevation), session, image path. A client that refuses
  impersonation is treated as anonymous.
- **Authorisation**: commands map to roles (Read / Operate / Administer). Only `GetHealth` and `GetSensors`
  exist (Read: interactive user or elevated admin or SYSTEM). Administer is disabled in this build.
- **Audit**: every connection refusal, denial and rejected request goes to the hash-chained audit log with
  caller SID/PID/image; at most 30 per minute, the rest counted and noted in the next entry.
- **Client** (`LUAV.Desktop/Services/ServiceClient`): connects with identification-level impersonation,
  then compares the pipe's server PID with the PID the Service Control Manager reports for service `LUAV`.
  On mismatch it sends nothing and shows "Refused". `--allow-development-service` accepts a console
  `LUAV.Service.exe` host, labelled unverified. The desktop keeps no LUAV.Windows reference (boundary
  unchanged); its two read-only queries use source-generated P/Invoke, hence `AllowUnsafeBlocks`.
- `Luav:ControlPipeName` (validated) lets development hosts such as Foundry use a unique name.

### Installation (`tools/service.ps1`)

- Binaries in `%ProgramFiles%\LUAV\Service` (admin-write), quoted image path (`New-Service`), LocalSystem
  (required for the kernel ETW provider), **manual start** for development builds, restart on failure.
- Service DACL: SYSTEM/Administrators control; interactive and service logons query only.
- `%ProgramData%\LUAV`: protected DACL (SYSTEM + Administrators) on the top folder; children reset to inherit.
  The service also applies this at start when running as SYSTEM and reports `service:data-acl` health,
  including whether it can still open its own log.
- The service's registrations moved to `ServiceComposition.Configure` so a test builds the real container.

### Supply chain

- `packages.lock.json` for every project; CI restores in locked mode (`RestoreLockedMode` when `CI=true`)
  and Foundry's restore gate uses `--locked-mode`.
- GitHub Actions pinned to full commit SHAs (latest v4.x of checkout, setup-dotnet, upload-artifact);
  checkout without persisted credentials. Dependabot proposes NuGet and Actions updates weekly as PRs.

## Defects found by the live install (fixed, regression-tested)

1. **Startup hang**: dependency-injection cycle HealthAggregator → ControlPipeServer → IpcRequestHandler →
   HealthAggregator. The SCM showed "Running" while the host never finished starting, and stop took the
   30 s timeout. Fixed with a health delegate; `ServiceCompositionTests` builds the real container and was
   shown to fail (timeout) on the cycle.
2. **Empty log-file DACL**: `icacls /inheritance:r ... /T` stripped inheritance from existing files, leaving
   the log unreadable even for SYSTEM, so the service logged nothing. Fixed (top folder only, children
   reset); the service now reports this condition as Faulted.

## Alternatives considered

- **gRPC / HTTP on localhost**: network-stack exposure, more dependencies, weaker caller identity. Rejected.
- **ALPC / COM**: more complex, no benefit for read-only status. Rejected.
- **Trust by client image path or a shared secret**: spoofable by any same-user process. Rejected; kernel
  token identity plus roles is used, and Authenticode checks are added once binaries are signed.
- **Automatic start**: rejected for development builds; a release installer will decide (with signing).

## Consequences / limitations

- Any interactive local user can read health (by design: status is not secret). No command can change
  state yet; Operate/Administer flows (UAC consent, confirmation tokens) remain to be designed (ADR-0010 Q4).
- An administrator can stop or reconfigure the service; LUAV reports but cannot prevent it (ADR-0004).
- Client verification trusts the SCM's PID. Binary signing (P4) is still needed so that the installed binary
  itself is authenticated.
- Real NETWORK/remote callers could not be tested locally; denial is covered by the DACL and unit tests with
  synthetic identities.
- Lock files pin transitive versions per project; changing a package needs `dotnet restore --force-evaluate`.
