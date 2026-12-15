# ADR-0010: Local IPC between desktop and service

- Status: Accepted (design); implementation M3
- Date: 2026-12-15

## Decision
Named pipe `\\.\pipe\LUAV.Control`, explicit DACL (SYSTEM, Administrators, INTERACTIVE; deny NETWORK,
ANONYMOUS), `FirstPipeInstance`; client authenticated by OS token of the connecting process; allow-listed
commands with roles Read/Operate/Administer; length-prefixed source-generated JSON, size-capped, strict
schema; every privileged request and denial audited. Desktop verifies the server is the LUAV service.

## Alternatives
gRPC over named pipes / HTTP on localhost (more dependencies, larger attack surface, port exposure);
COM (complex security model); shared memory (no built-in authentication).

## Open questions
- Q1: Signer verification of the client requires LUAV binaries to be code-signed (risk R11).
- Q2: Push notifications to the UI: second pipe or server-initiated messages on the same connection.
- Q3: Multi-user sessions (fast user switching) — one UI per session; Read data filtered per user?
- Q4: UAC consent flow for Administer commands when the user is a filtered admin.
