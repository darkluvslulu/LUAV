# ADR 0002: First sensor — standard ETW Kernel-Process provider via TraceEvent

- Status: Accepted
- Amended by: ADR-0016 (live verification 2026-12-15; payload decoding, identity, health semantics)
- Date: 2026-12-15

## Context

LUAV needs real process telemetry built only on capabilities available to any vendor
(ADR 0001, "capability before dependency"). Process lineage is the foundation for behavioural detection.

## Decision

- Use the **Microsoft-Windows-Kernel-Process** manifest provider (`22fb2cd6-…`, keyword `0x10`),
  events 1 (ProcessStart) and 2 (ProcessStop). This is standard ETW: no MVI, ELAM or PPL required.
- Consume it with **Microsoft.Diagnostics.Tracing.TraceEvent 4.0.2** (Microsoft, MIT licence,
  no known vulnerabilities at time of adoption) rather than hand-written P/Invoke.
- New project `LUAV.Sensor.Providers` (`net10.0-windows`), separate from engine code so the engine
  never references a provider.
- Normalisation lives in a pure `KernelProcessNormalizer`; unknown event ids return null, never a guess.
- ETW callback → **bounded channel** (4096). When full, events are **dropped and counted**
  (`SensorHealthReport.DroppedEvents`) so the ETW thread never blocks and the loss is visible.
- Not elevated → `Unavailable` with reason; session failure or unexpected end → `Faulted`.
- `SensorEvent` gained `ParentProcessId` for lineage.

## Consequences / limitations

- **Requires administrator.** In production this runs inside the future LUAV service (LocalSystem).
- Image names are NT device paths (`\Device\HarddiskVolumeN\…`); conversion to DOS paths is future work.
- ETW is best-effort: buffer loss inside ETW itself is not yet measured (only LUAV-side drops are).
- One session per process; orphaned sessions after a crash are not yet cleaned up.
- Live event delivery has only been verified manually with `tools/LUAV.Probe`, not in CI.
