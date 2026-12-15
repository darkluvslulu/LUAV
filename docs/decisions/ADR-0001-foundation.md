# ADR 0001: Foundation — runtime, build policy and initial project boundaries

- Status: Accepted
- Date: 2026-12-15

## Context

LUAV starts from an empty repository. The engineering requirements (CLAUDE.md) propose ~23 components
but explicitly forbid creating empty projects without justification.

## Decision

1. **Runtime:** .NET 10 (LTS), x64, Windows. SDK pinned via `global.json` (10.0.1xx, roll forward on feature band).
   Verified locally with SDK 10.0.404.
2. **Build policy** (`Directory.Build.props`): nullable enabled, warnings as errors, .NET analysers at
   `latest-recommended`, code style enforced in build, deterministic builds, NuGet audit on all
   (including transitive) packages. Package versions are centrally managed (`Directory.Packages.props`).
3. **Initial projects** — only those with real content:
   - `LUAV.Domain` — provider-independent model (`SensorEvent`). No dependencies.
   - `LUAV.Sensor.Contracts` — `IEventSource`, `ISensorHealth`, health states. Depends only on Domain.
   - `LUAV.Core` — engine-side logic; currently `SensorHealthMonitor` (visibility-loss detection).
   - `LUAV.Tests` — xUnit.
   `LUAV.Contracts` (IPC contracts) is deferred until the service/desktop boundary exists.
4. **Health semantics:** a sensor is never reported healthy until it has actually delivered an event.
   `Unknown`, `Starting`, `Unavailable`, `Stale` and `Faulted` are distinct, and `Unavailable`/`Faulted`
   cannot be overwritten by late events.

## Consequences

- The detection engine can be developed and tested against `IEventSource` without any real provider.
- No restricted Microsoft capability (ELAM, PPL, ETW-Ti, WESP) is assumed; providers needing them will
  report `Unavailable` with a reason.
- Restricted-capability eligibility research is still outstanding and needs its own ADR.
