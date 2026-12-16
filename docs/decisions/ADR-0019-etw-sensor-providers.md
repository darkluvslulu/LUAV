# ADR-0019: Shared ETW sensor engine and file, registry, network and image-load providers

- Status: Accepted
- Date: 2026-12-16
- Extends: ADR-0016 (process telemetry). Details: [TELEMETRY_PROVIDERS.md](../architecture/TELEMETRY_PROVIDERS.md).

## Context

Only process start/stop had a real provider. File, registry and network were catalogue entries marked "planned".
The process sensor's supervision (session start, recovery, loss accounting, self-test, stop) lived in one class, so
adding providers would have copied ~370 lines four times. The audit also found that a sensor could never be started
again once it reached `Stopped`, `Failed` or `Unavailable` (terminal states blocked the new run).

## Decision

1. **One shared engine**, `EtwEventSource<TRecord>`: capability check, bounded pipeline, recovery with back-off,
   provider-loss accounting, a per-sensor visibility self-test and clean stop. Sensors supply a parser, a pure
   normaliser, an optional raw-record filter (`Queue` / `Filtered` / `Internal`) and their self-test. The process
   sensor was moved onto it unchanged in behaviour (its 22 existing tests pass unmodified).
2. **One ETW session per sensor** (loss isolation; 5 of the system's 64 sessions), with kernel-side event-id filtering.
3. Providers: Kernel-Process (IMAGE keyword, own session) → new `EventAction.ImageLoad` / `SensorEventKind.Image` /
   `ImageLoadEvent`; Kernel-File; Kernel-Registry; Kernel-Network (TCP connect/accept). Field layouts taken from the
   providers' manifests; byte order and local/remote semantics verified on real events.
4. **By-design filtering is counted separately** (`SensorMetrics.Filtered`) from loss (`Dropped`, `Lost`): file
   writes coalesced per (process, file) per second; writes to unknown file names, failed registry operations and
   `CreateKey` that opened an existing key are filtered.
5. **Restart**: `SensorHealthMonitor.BeginRun()` starts each run from any state, clearing per-run findings.
6. **Session names are configurable** (`EtwSourceOptions.SessionName`). Starting a session takes over any session
   with the same name, so the probe (`LUAV-Probe-*`) and tests (`LUAV-Test-*`) must not use the service's names;
   before this change the live process test would have stopped an installed service's process sensor.
7. **Service configuration** `Luav:Sensors:*` turns optional sensors off; they are then reported "Disabled by
   configuration" (`SensorImplementation.DisabledByConfiguration`), never hidden.
8. **Foundry telemetry stage**: Foundry runs `LUAV.Probe --sensors all --exercise` (harmless temp file, volatile
   registry key, loopback TCP, `cmd.exe`), and records per sensor: started, events, dropped/lost, rejected/filtered,
   final state, clean-stop time, probe CPU/memory. A failed check fails the cycle. Without elevation the stage is
   recorded `NotVerified` and checks that every sensor reported `Unavailable` (a sensor claiming to run without
   rights fails the cycle). Standalone: `LUAV.Foundry telemetry`.

## Alternatives considered

- **One session with all providers**: fewer sessions, but a file-write storm would cause loss in process and network
  telemetry. Rejected.
- **Classic NT Kernel Logger** (`SystemTraceControlGuid`): single system-wide session other tools also use; taking it
  over would break them. Rejected.
- **FileSystemWatcher / RegNotifyChangeKeyValue**: no process attribution, per-directory/key scope. Rejected.
- **Emitting every write I/O**: thousands per second during builds, with no consumer needing per-I/O detail yet;
  coalescing keeps the rate signal per file. The window is configurable (0 = all).

## Consequences / open items

- Registry key paths can be partial (`RegistryEvent.KeyPathComplete = false`) when a key was opened, relative to a
  handle LUAV never saw, before tracing began. Key handles are tracked from OpenKey/CreateKey/CloseKey (bounded table,
  closed handles forgotten so reused object addresses are never misnamed). Partial paths are never given a guessed
  root; detection must treat them as weaker evidence. File rename: the event's path is the new name (verified on a
  live payload dump); the old name comes from the file-name table.
- The installed service was not updated with the new sensors in this change; its idle cost with all five sensors is
  not yet measured.
- Foundry telemetry verification needs an elevated Foundry run; CI is not elevated, so CI records `NotVerified`.
