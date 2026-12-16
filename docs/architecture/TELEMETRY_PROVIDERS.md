# Telemetry providers

- Status: implemented 2026-12-16 (ADR-0019). Extends [PROCESS_TELEMETRY.md](PROCESS_TELEMETRY.md).
- Every provider below is a **standard, documented, user-mode** Windows ETW provider. None needs Microsoft Virus
  Initiative membership, PPL, ELAM or a driver. All need **administrator rights** (kernel providers); without them
  each sensor reports `Unavailable` and produces nothing.

## Providers and events

Each sensor has its **own ETW real-time session**, so a burst in one (e.g. file writes during a build) cannot make
another lose events. The kernel-side event-id filter (`EVENT_FILTER_TYPE_EVENT_ID`) keeps unused events out of the
buffers entirely.

| Sensor (`SourceId`) | Provider (GUID) | Keywords | Event ids → LUAV action | Live-verified |
|---|---|---|---|---|
| `etw.kernel-process` | Microsoft-Windows-Kernel-Process `22fb2cd6-…-2fad1fd0e716` | 0x10 PROCESS | 1 → `ProcessStart`, 2 → `ProcessStop` | Yes (M4) |
| `etw.kernel-image` | Microsoft-Windows-Kernel-Process (same provider, separate session) | 0x40 IMAGE | 5 → `ImageLoad` | Yes |
| `etw.kernel-file` | Microsoft-Windows-Kernel-File `edd08927-…-c2560fb5c289` | 0x10 FILENAME, 0x200 WRITE, 0x400 DELETE_PATH, 0x800 RENAME_SETLINK_PATH, 0x1000 CREATE_NEW_FILE | 30 → `FileCreate`, 16 → `FileWrite`, 26 → `FileDelete`, 27 → `FileRename`; 10/11 name bookkeeping | Yes (create, write, rename, delete) |
| `etw.kernel-registry` | Microsoft-Windows-Kernel-Registry `70eb4f03-…-33d13d5413bd` | 0x1000 CreateKey, 0x2000 OpenKey, 0x1 CloseKey, 0x100 SetValueKey, 0x200 DeleteValueKey, 0x4000 DeleteKey | 1 → `RegistryCreateKey`, 5 → `RegistrySetValue`, 3/6 → `RegistryDelete`; 2/13 key-handle tracking | Yes (key create, value set, value delete, key delete) |
| `etw.kernel-network` | Microsoft-Windows-Kernel-Network `7dd42a49-…-43d979153a88` | 0x10 IPV4, 0x20 IPV6 | 12/28 → `NetworkConnect`, 15/31 → `NetworkAccept` (TCP) | Yes |

Field layouts were read from the providers' own manifests on Windows 11 10.0.26300 (TraceEvent
`RegisteredTraceEventParser`), not assumed. Semantics that manifests do not state were checked against real events
with `LUAV.Probe --exercise`:

- Kernel-Network ports are **network byte order** (converted); `saddr/sport` is the **local** end and
  `daddr/dport` the remote end for both connect and accept (verified with a loopback connection of known ports).
- Kernel-File `ProcessID` in the event header is the issuing process (verified = the probe's own PID for its writes).
  Paged/cached writes flushed later by the system are attributed to System (4).

## Normalised fields

| Event | Fields | Not provided (never invented) |
|---|---|---|
| `ImageLoadEvent` | process PID, image path (drive-letter form), base, size | process start time (correlate with lineage) |
| `FileEvent` | process PID, path; rename: old path and new path | process start time |
| `RegistryEvent` | process PID, key (`HKLM\…`, `HKU\…`, or a partial path with `KeyPathComplete = false`), value name (empty string = default value) | data written; the root of a partial path |
| `NetworkEvent` | process PID, local and remote endpoint, TCP | UDP, DNS name, bytes |

PIDs alone are not unique identities: these providers carry no process start time, so consumers join them to
`etw.kernel-process` events (PID + time window) via the lineage tracker.

## By-design filtering (counted, not loss)

`SensorMetrics.Filtered` counts raw events a sensor discards before queueing; it is separate from `Dropped` (queue
full) and `Lost` (ETW buffers full), which degrade health.

- **File writes are coalesced**: at most one `FileWrite` per (process, file) per second (`WriteCoalesceWindow`).
- **Writes to files whose name was not seen** since the session started are filtered: Kernel-File identifies writes
  by a file key, and the name is learned from name events; there is no guessing.
- The file-key → name table is bounded (200 000 entries); when full it resets (counted in `NameTableResets`).
- **Registry**: failed operations (non-zero status), `CreateKey` that only opened an existing key, and changes to a key
  of which nothing at all is known are filtered. Open/close events are handle bookkeeping (not counted).

## Health

Shared by all sensors (`EtwEventSource<T>`): `Starting → Healthy`; `Degraded` on recent recovery, drops, provider
loss, or a failed visibility self-test; `Unavailable` without rights; `Failed` after 5 restarts in 10 minutes;
`Stopped` after a clean stop. **A sensor can be started again after it stopped, failed or was unavailable** (each
read is a new run). Each sensor's self-test causes one harmless event of its own kind and checks it was observed:

| Sensor | Self-test |
|---|---|
| process / image | start `cmd.exe /c exit 0`; see its start / its image loads |
| file | create and delete `%TEMP%\luav-selftest-<guid>.tmp` |
| registry | create volatile `HKCU\Software\LUAV-SelfTest-<guid>`, set a value, delete |
| network | loopback TCP connection between two ephemeral ports |

## Session names

ETW session names are machine-wide, and starting a session takes over one with the same name. The service uses
`LUAV-Kernel{Process,Image,File,Registry,Network}`; the probe uses `LUAV-Probe-*` and tests `LUAV-Test-*`
(`EtwSourceOptions.SessionName`), so running them never stops an installed service's sensors.

## Configuration (service)

`Luav:Sensors:ImageLoads|File|Registry|Network` (default `true`). A switched-off sensor is listed as
"Disabled by configuration", never hidden. Process start/stop always runs.

## Limitations

- **Registry key paths can be partial.** Kernel-Registry names most changes only by a kernel key object, and names
  opened keys relative to a base handle (live dump: `BaseName` empty, `RelativeName` = `Software\…`). LUAV tracks key
  handles from OpenKey/CreateKey/CloseKey (bounded at 65 536, reset counted in `KeyTableResets`; a closed handle is
  forgotten so a reused object address is never misnamed). A key opened before tracing began, relative to a handle
  LUAV never saw, is reported with only the named part and `KeyPathComplete = false`; the validator rejects a partial
  path that claims a root and a complete one that does not. Detection must weigh partial paths as weaker evidence.
  In the live run the controlled HKCU changes all resolved to complete `HKU\<SID>\…` paths.
- **Registry handle tracking costs parsing**: open/close are the busiest registry events (about 45 000 raw events in
  25 s on an idle desktop); measured probe CPU stayed at 0.14 %, but a registry-heavy workload has not been measured.
- **File rename**: RenamePath's `FilePath` is the **new** path (live payload dump); the old path comes from the file-key
  name table. Renames of files whose earlier name is unknown are filtered, not guessed.
- No reads, no UDP, no DNS, no image unloads, no registry value data.
- Requires administrator; an administrator (or malware running as one) can stop the sessions. LUAV reports the
  session ending (`Degraded`/`Failed`) but cannot prevent it (ADR-0004).
- Event-id filtering requires Windows 8.1 or later.

## Measured (live, elevated, all five sensors, 25 s, Windows 11, 20 cores)

From `docs/performance/baselines/sensors-all-live-25s.json` (`LUAV.Probe 25 --sensors all --exercise`):

| Sensor | Running after | Delivered | Dropped | Provider-lost | Mean ingest latency | Normalise |
|---|---|---|---|---|---|---|
| process | – | 15 | 0 | 0 | 99 ms | 201 µs* |
| image | – | 100 | 0 | 0 | 117 ms | 28 µs |
| file | – | 50 (766 filtered) | 0 | 0 | 84 ms | 62 µs |
| registry | – | 112 (44 870 filtered) | 0 | 0 | 100 ms | 20 µs |
| network | – | 5 | 0 | 0 | 90 ms | 575 µs* |

All 13 controlled actions were observed (process start/stop, image load, file create/write/rename/delete, registry
key create/value set/value delete/key delete, TCP connect/accept). Sessions reached running in about 235 ms (previous run).

\* includes first-call JIT on a short run; the M4 process benchmark measured 87 ns per normalisation.
Probe process (all five sessions + exercise): **0.14 % average CPU of all cores, 38 MB peak private**. Clean stop of
all five sessions: **9.9 ms**. A run before handle tracking measured 0.40 % and 33 MB; CPU on a 25 s run is noisy. Ingest latency is dominated by ETW delivery (50 ms flush interval). The installed
service has not been updated with these sensors yet, so the service idle baseline (0.018 %) is unchanged.
