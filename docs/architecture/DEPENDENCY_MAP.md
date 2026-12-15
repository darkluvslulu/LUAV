# Authoritative Dependency Map

- Status: Accepted (M1), 2026-12-15. Supersedes the graph in `COMPONENT_BOUNDARIES.md`.
- A project not in this table must not be created without updating this file and an ADR.

```mermaid
flowchart BT
  Domain[LUAV.Domain]
  SC[LUAV.Sensor.Contracts] --> Domain
  Core[LUAV.Core] --> SC
  Core --> Domain
  Det[LUAV.Detection*] --> Core
  Int[LUAV.Intelligence*] --> Det
  Int --> Core
  Prov[LUAV.Sensor.Providers] --> Core
  Prov -. TraceEvent .-> X1((NuGet))
  Win[LUAV.Windows*] --> Domain
  Sto[LUAV.Storage*] --> Domain
  Sto -. Microsoft.Data.Sqlite .-> X2((NuGet))
  Con[LUAV.Contracts*] --> Domain
  Svc[LUAV.Service*] --> Prov & Win & Sto & Int & Con
  Desk[LUAV.Desktop*] --> Con
  Desk -. Avalonia .-> X3((NuGet))
  Tests[LUAV.Tests] --> Prov
  Probe[tools/LUAV.Probe] --> Prov
  Foundry[LUAV.Foundry*] -. process/IPC only .-> Svc
```
`*` = planned, not yet created.

| Assembly | Allowed LUAV references | Allowed third-party | Target | Status |
|---|---|---|---|---|
| LUAV.Domain | — | — | net10.0 | Exists |
| LUAV.Sensor.Contracts | Domain | — | net10.0 | Exists |
| LUAV.Core | Domain, Sensor.Contracts | — | net10.0 | Exists |
| LUAV.Detection | Domain, Sensor.Contracts, Core | YARA-X native (via own interop, M4, ADR needed) | net10.0 | Planned M4 |
| LUAV.Intelligence | Domain, Sensor.Contracts, Core, Detection | — | net10.0 | Planned M6 |
| LUAV.Sensor.Providers | Domain, Sensor.Contracts, Core | Microsoft.Diagnostics.Tracing.TraceEvent | net10.0-windows | Exists |
| LUAV.Windows | Domain | — | net10.0-windows | Planned M3 |
| LUAV.Storage | Domain | Microsoft.Data.Sqlite | net10.0 | Planned M3 |
| LUAV.Contracts | Domain | — (System.Text.Json is BCL) | net10.0 | Planned M3 |
| LUAV.Service | all privileged-side + Contracts | Microsoft.Extensions.Hosting.WindowsServices, Serilog (to evaluate) | net10.0-windows | Planned M3 |
| LUAV.Desktop | Contracts, Domain | Avalonia, CommunityToolkit.Mvvm (to evaluate) | net10.0-windows | Planned M5 |
| LUAV.Foundry | none (observes via processes/IPC/files) | BenchmarkDotNet (bench project) | net10.0-windows | Planned M9 |

## Forbidden edges (never)

- Desktop → Service, Providers, Storage, Windows, Detection, Intelligence.
- Domain / Sensor.Contracts / Core / Detection / Intelligence → TraceEvent, SQLite, Avalonia, any
  `*-windows` target, P/Invoke.
- Any product assembly → Foundry, tools, tests.

## Enforcement

- [Exists] `ArchitectureTests` (reflection over referenced assemblies) for Domain, Sensor.Contracts, Core.
- [Planned] Extend to each new assembly at creation; add a test that Desktop's closure excludes
  Service/Providers/Storage.
