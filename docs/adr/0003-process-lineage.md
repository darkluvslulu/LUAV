# ADR 0003: Process lineage tracking and device path conversion

- Status: Accepted
- Date: 2026-12-15

## Context

Behavioural detection (e.g. "Office spawns PowerShell") needs reliable parent/child lineage.
Windows reuses PIDs, so resolving a parent by PID at query time can link a child to an unrelated process.
ETW reports images as NT device paths, which rules and users cannot easily match.

## Decision

- `LUAV.Core.Lineage.ProcessLineageTracker` consumes normalised `SensorEvent`s (provider-independent).
- The parent link is an **object reference resolved when the child starts**, and only if the candidate parent
  started no later than the child. Later PID reuse therefore cannot rewrite lineage.
- An exited parent remains reachable from its living descendants.
- Memory is bounded: `maxLive` running entries (oldest evicted and counted in `EvictedLive`, which signals
  missed stop events) and a `maxExited` queue of recently exited processes.
- `DevicePathConverter` maps `\Device\HarddiskVolumeN` prefixes to drive letters via `QueryDosDevice`,
  matching whole path components only, reloading once on an unknown device, and leaving unmatched paths
  unchanged. It is applied inside the ETW provider, before events reach the engine.

## Consequences / limitations

- Processes started before LUAV began have no observed parent (`Parent == null`, `ParentProcessId` kept).
- Ancestors are kept alive only while a descendant references them; the exited queue does not yet support lookup.
- Network shares (`\Device\Mup\…`) and volumes without a drive letter remain as device paths.
- Lineage is not yet persisted; it is rebuilt from events after a restart.
