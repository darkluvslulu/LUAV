# ADR-0004: No dependency on restricted Microsoft capabilities

- Status: Accepted
- Date: 2026-12-15

## Context

ELAM, AM-PPL, ETW Threat-Intelligence, Windows Security Center/WESP registration and kernel driver
signing are, per public Microsoft documentation, restricted to vendors meeting MVI or hardware-signing
requirements (exact current criteria: to be verified, risk register R5–R11). LUAV has none of these.

## Decision

- Core detection, intelligence, storage, testing and UI must function using only standard user-mode
  capabilities (standard ETW providers, Event Log, Win32 APIs) available to an administrator service.
- Each restricted capability gets its own provider/adapter that reports `Unavailable` with the
  eligibility reason. No stub may emit events or report Healthy.
- No kernel driver is planned. Driver research, if any, happens only in isolated test-signing VMs and
  never ships.

## Consequences / limitations

- LUAV cannot currently protect itself from administrator-level termination; this is surfaced in the UI.
- Some telemetry (e.g. ETW-TI memory events) is unavailable; memory-attack detection will be weaker.

## Amendment (M1, 2026-12-15): gating model

Restricted capabilities are represented in code through `IEventSource.EvaluateCapability()` returning
`SensorCapability(Unavailable, Requirement, Reason)`, e.g. `Requirement = "AM-PPL (MVI membership)"`.
A gated provider class may exist only when it contains a real implementation usable once eligibility is
obtained; until then the capability is documented here and in the risk register, not stubbed in code.
