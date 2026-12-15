# ADR-0007: Sensor abstraction v1

- Status: Accepted
- Date: 2026-12-15
- Details: docs/architecture/SENSOR_CONTRACTS.md

## Context
M0 found: free-form string actions, no event identity/sequence, PID-only process identity,
no provider-side loss reporting, health and capability conflated.

## Decision
- Typed event hierarchy (`ProcessEvent`, `FileEvent`, `RegistryEvent`, `NetworkEvent`) over an abstract
  `SensorEvent` with `EventId` (UUIDv7), `SourceId`, per-source `Sequence`, source `Timestamp`,
  `ReceivedAt`, actor `ProcessIdentity` (PID + start time), optional provider `CorrelationId`.
- Closed `EventAction` enum; kind derived from action ranges.
- `IEventSource : ISensorHealth` with `EvaluateCapability()`; `IEventNormalizer<TRaw>` pure.
- Health report carries `DroppedEvents` (LUAV) and `LostEvents` (provider, nullable).
- **No per-kind source interfaces** (IProcessEventSource etc.): one stream per provider, kind on the type.

## Alternatives
Per-kind interfaces (rejected: multi-kind providers, N subscriptions); a single flat event with a
property bag (rejected: untyped, error-prone, allocation-heavy).

## Consequences
Breaking change to the M0 baseline model, done now while there is one provider. Unit tests and the
architecture test were updated.
