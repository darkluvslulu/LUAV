# Process telemetry (StandardETW)

Status: implemented in M4. Decision record: [ADR-0016](../decisions/ADR-0016-standard-etw-process-telemetry.md).

> File, registry, network and image-load providers, and the shared engine all sensors use: see [TELEMETRY_PROVIDERS.md](TELEMETRY_PROVIDERS.md) (ADR-0019).

## Data flow

```mermaid
flowchart LR
  K[Kernel-Process ETW<br/>real-time session] -->|callback: Offer only| Q[(Bounded channel<br/>8,192, drop-newest)]
  F[Flush timer 50 ms] -.-> K
  Q --> N[Normalise<br/>KernelProcessNormalizer]
  N --> E[Enrich<br/>ProcessInspector<br/>identity-verified]
  E --> V[Validate<br/>SensorEventValidator]
  V --> C[Consumers:<br/>lineage, detection]
  Q -. drops .-> H[SensorHealthMonitor]
  N -. rejected .-> H
  V -. rejected .-> H
  S[Supervisor:<br/>start, recover, self-test] --> K
  S --> H
```

| Component | Project | Responsibility |
|---|---|---|
| `EtwKernelProcessTrace` | Sensor.Providers | ETW session, payload read, raw ImageName decode, flush, lost-event count |
| `EtwProcessEventSource` | Sensor.Providers | Lifecycle, supervisor/recovery, self-test, enrichment hook |
| `EventPipeline<T>` | Core | Bounded queue, sequence numbers, normalise → enrich → validate, metrics |
| `SensorHealthMonitor` | Core | State machine and metrics (rate, latency, drops, loss, recoveries) |
| `ProcessInspector` | Windows | Creation-time check, command line, user SID, image path |
| `ProcessLineageTracker` | Core | PID-reuse-safe parent/child tracking |
| `RestrictedCapabilities` | Sensor.Providers | Honest descriptors for ETW-TI, AM-PPL, ELAM, WESP |

## Event fields

| Field | Start | Stop | Source |
|---|---|---|---|
| PID, sequence number, create time | ✔ | ✔ | ETW payload |
| Parent PID + parent sequence number | ✔ | — | ETW payload |
| Session ID | ✔ | — | ETW payload |
| Image path (`C:\…`) | ✔ | file name only | raw payload decode / ETW payload, device path converted; live-process fallback |
| Exit code | — | ✔ | ETW payload |
| Command line, user SID | when enrichment is Complete | — | live process, identity-verified |
| Enrichment outcome | ✔ | NotAttempted | pipeline |

## Health

| State | Meaning |
|---|---|
| Starting | Session being created. |
| Healthy | Session running. A quiet machine stays Healthy; notes say if no events yet or self-test pending. |
| Degraded | Running, but within the last 5 min: a recovery, ETW-reported loss, or queue drops; or the self-test failed. |
| Unavailable | Not elevated or access denied. No retry. |
| Failed | More than 5 recoveries in 10 min, or an unrecoverable error. |
| Stopped | Consumer stopped reading; session torn down. |

Metrics on every report: received, delivered, dropped, ETW lost (null if unknown), rejected (+ last reason),
queue depth/capacity, events/s (60 s window), mean/max ingest latency, mean processing time, recovery attempts.

## Performance baseline (M4)

Measured with `tools/LUAV.Probe` elevated, on the development machine (Windows 11 Home 26300). Reports are in
[`docs/performance/baselines/`](../performance/baselines/). The probe process includes the .NET runtime, so
these are upper bounds for the sensor alone.

| Scenario | Flush | Delivered | Dropped / ETW lost | Mean / max latency | Avg CPU (all cores) | Peak private |
|---|---|---|---|---|---|---|
| Idle, 60 s | 50 ms | 12 | 0 / 0 | 96 / 149 ms | 0.056 % | 14.0 MB |
| Idle, 60 s | none | 12 | 0 / 0 | 1,930 / 2,992 ms | 0.060 % | 14.4 MB |
| 200 processes in 0.69 s | 50 ms | 807 | 0 / 0 | 97 / 175 ms | 0.21 % | 27.1 MB |
| 200 processes in 0.65 s | 250 ms | 808 | 0 / 0 | 299 / 495 ms | 0.18 % | 21.0 MB |
| 200 processes in 0.71 s | none | 807 | 0 / 0 | 749 / 2,013 ms | 0.15 % | 16.2 MB |

Burst enrichment at 50 ms: 325 Complete, 80 ProcessExited of 405 starts; all 200 controlled processes'
starts were identity-matched and all 200 stops observed; 33 PIDs were reused during the run.

Micro-benchmarks (`bench/LUAV.Benchmarks`, BenchmarkDotNet ShortRun):

| Operation | Mean | Allocated |
|---|---|---|
| Normalise one start record | 87 ns | 256 B |
| Pipeline per event (offer → deliver) | 431 ns | 702 B |
| Inspect live process (identity + command line + SID) | 6.6 µs | 1,344 B |

**Not yet measured:** the rate at which ETW loss or queue drops begin; a 1-hour service idle profile; disk I/O.

## How to verify

```powershell
# Unit + integration (no admin needed; the live ETW test is skipped with a reason)
dotnet test --solution LUAV.slnx -c Release
# Live (administrator PowerShell)
tests\LUAV.Tests.Windows\bin\Release\net10.0-windows\LUAV.Tests.Windows.exe -class LUAV.Tests.Windows.LiveKernelProcessTests
dotnet run -c Release --project tools/LUAV.Probe -- 30 --stress 200 --quiet --report probe.json
dotnet run -c Release --project tools/LUAV.Probe -- 5 --dump-payload
```
