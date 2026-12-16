# Authoritative Dependency Map

- Status: Accepted (M1), amended M2 (ADR-0014), 2026-12-15. Supersedes the graph in `COMPONENT_BOUNDARIES.md`.
- A project not in this table must not be created without updating this file and an ADR.

```mermaid
flowchart BT
  Domain[LUAV.Domain]
  SC[LUAV.Sensor.Contracts] --> Domain
  Core[LUAV.Core] --> SC
  Core --> Domain
  Det[LUAV.Detection] --> Core
  Int[LUAV.Intelligence] --> Det
  Int --> Core
  Prov[LUAV.Sensor.Providers] --> Core
  Prov --> Win
  Prov -. TraceEvent .-> X1((NuGet))
  Win[LUAV.Windows] --> Domain
  Sto[LUAV.Storage] --> Core
  Sto -. Microsoft.Data.Sqlite .-> X2((NuGet))
  Con[LUAV.Contracts] --> Domain
  Svc[LUAV.Service] --> Prov & Win & Sto & Con & Det
  Desk[LUAV.Desktop] --> Con
  Desk -. Avalonia .-> X3((NuGet))
  TU[LUAV.Tests.Unit] --> Det & Sto & Con
  TW[LUAV.Tests.Windows] --> Svc & Desk
  Probe[tools/LUAV.Probe] --> Prov
  Foundry[tools/LUAV.Foundry] -. process/IPC only .-> Svc
```
`*` = planned, not yet created.

| Assembly | Allowed LUAV references | Allowed third-party | Target | Status |
|---|---|---|---|---|
| LUAV.Domain | — | — | net10.0 | Exists |
| LUAV.Sensor.Contracts | Domain | — | net10.0 | Exists |
| LUAV.Core | Domain, Sensor.Contracts | — | net10.0 | Exists |
| LUAV.Detection | Domain, Sensor.Contracts, Core | YARA-X C API (native, loaded from an exact path, not bundled; ADR-0020) | net10.0 | Exists (M5: static inspection engine, PE parser, rules, archives, YARA-X binding) |
| LUAV.Intelligence | Domain, Sensor.Contracts, Core, Detection | — | net10.0 | Exists (M6: correlation engine, rules, alerts; ADR-0021) |
| LUAV.Sensor.Providers | Domain, Sensor.Contracts, Core, Windows | Microsoft.Diagnostics.Tracing.TraceEvent | net10.0-windows | Exists |
| LUAV.Windows | Domain | — | net10.0-windows | Exists (M2: path conversion, privilege queries; M4: process inspection, PPL query; M5: Authenticode, file ids) |
| LUAV.Storage | Domain, Core (persistence interfaces, ADR-0014) | Microsoft.Data.Sqlite | net10.0 | Exists (M2) |
| LUAV.Contracts | Domain | — (System.Text.Json is BCL) | net10.0 | Exists (M2: message format; transport M3) |
| LUAV.Service | Providers, Windows, Storage, Contracts, Detection (M5), Intelligence (M6) | Microsoft.Extensions.Hosting(.WindowsServices), Serilog | net10.0-windows | Exists (ADR-0017: control pipe server, installable service) |
| LUAV.Desktop | Contracts, Domain | Avalonia 12.2.1, CommunityToolkit.Mvvm | net10.0-windows | Exists (M2 shell; ADR-0017: verified pipe client, own read-only P/Invoke for pipe server PID and SCM status) |
| tools/LUAV.Foundry | none (observes via processes/IPC/files) | — | net10.0 | Exists (M2: quality gates) |
| tools/LUAV.Probe | Sensor.Providers, Core, Windows, Detection | — | net10.0-windows | Exists (developer probe; M4: stress, report, payload dump) |
| bench/LUAV.Benchmarks | Sensor.Providers, Detection (and transitively Core, Windows) | BenchmarkDotNet 0.15.8 (MIT) | net10.0-windows | Exists (M4) |

## Forbidden edges (never)

- Desktop → Service, Providers, Storage, Windows, Detection, Intelligence.
- Domain / Sensor.Contracts / Core / Detection / Intelligence → TraceEvent, SQLite, Avalonia, any
  `*-windows` target, P/Invoke.
- Any product assembly → Foundry, tools, tests.

## Enforcement

- [Exists] `tests/LUAV.Tests.Windows/ArchitectureTests.cs`: allow-lists for Domain, Sensor.Contracts, Core,
  Detection, Contracts, Storage, Windows; deny-list for Desktop (no Service, Providers, Storage, Windows,
  Core, Detection, TraceEvent, SQLite); engine assemblies may not reference Avalonia, SQLite or TraceEvent.
- New assemblies must be added to these tests when created.
