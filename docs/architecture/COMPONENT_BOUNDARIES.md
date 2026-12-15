# LUAV — Component Boundaries

> **Superseded** by [DEPENDENCY_MAP.md](DEPENDENCY_MAP.md) (M1) for the dependency graph. The M0 audit findings below remain valid.

- Status: Draft (M0), 2026-12-15
- Rule: **create a project only when it has real code and a reason to be separate** (privilege,
  platform, dependency isolation, or independent testability).

## Dependency graph (arrows = "depends on")

```
                          LUAV.Domain  (no dependencies)
                         ▲     ▲      ▲
       LUAV.Sensor.Contracts   │      LUAV.Contracts (IPC DTOs)
              ▲                │             ▲          ▲
        LUAV.Core ─────────────┘             │          │
       ▲     ▲      ▲                        │          │
 Detection  Intelligence  Storage            │          │
       ▲        ▲          ▲                 │          │
       └── LUAV.Service ───┴─────────────────┘   LUAV.Desktop
                ▲
   LUAV.Sensor.Providers (Windows, TraceEvent)
   LUAV.Windows (P/Invoke, ACLs, services)

 LUAV.Foundry → (process/IPC only; no project references into product code)
```

## Existing projects

| Project | Exists | Depends on | Why separate |
|---|---|---|---|
| LUAV.Domain | yes | — | Pure model, shared by everything |
| LUAV.Sensor.Contracts | yes | Domain | Engine must not see providers |
| LUAV.Core | yes | Domain, Sensor.Contracts | Health + lineage; platform-neutral |
| LUAV.Sensor.Providers | yes | Core | Windows-only, third-party ETW dependency isolated here |
| LUAV.Tests | yes | Providers (transitively all) | — |
| tools/LUAV.Probe | yes | Providers, Core | Dev diagnostic only, not shipped |

## Planned projects and when to create them

| Proposed | Create when | Notes |
|---|---|---|
| LUAV.Contracts | Service/Desktop IPC starts (M3) | DTOs only; no logic |
| LUAV.Detection | First static analyser (hash/PE/YARA-X) | Platform-neutral where possible |
| LUAV.Intelligence | Findings need aggregation | Scoring, explanation |
| LUAV.Storage | Persistence needed | Only project referencing SQLite |
| LUAV.Windows | Second Windows P/Invoke consumer appears | Move `DevicePathConverter` here then |
| LUAV.Service | M3 | Composition root for privileged side |
| LUAV.Desktop | After IPC exists | Composition root for UI |
| LUAV.Quarantine | First remediation feature | Service-only |
| LUAV.Foundry | After service + desktop exist | Separate solution folder |

**Merged / deferred:** Behaviour, EDR, Ransomware, ExploitProtection, Memory, Network, WebProtection,
Trust, Exposure start as **namespaces** inside Detection/Intelligence and are split out only when they
gain a distinct dependency or privilege requirement.

## Independence rules (enforced by review; to be enforced by an architecture test)

1. Domain, Sensor.Contracts, Core, Detection, Intelligence must not reference Windows-only APIs,
   TraceEvent, SQLite, Avalonia or IPC.
2. Nothing references LUAV.Sensor.Providers except the Service composition root (and tests/tools).
3. Desktop references only Contracts (and Domain). It never references Service, Providers, Storage or
   Quarantine.
4. Gated capabilities (WESP, ETW-TI) live in their own provider classes behind `IEventSource`.
5. Foundry observes LUAV through processes, files and IPC only.

## Audit findings on current boundaries

- `LUAV.Tests` is one project referencing everything; split into unit (platform-neutral) and
  Windows/integration projects when the admin-only tests arrive.
- `SensorEvent.Action` is a free-form string. Before detection rules depend on it, replace with a
  closed vocabulary (enum or constants) to avoid silent mismatches.
- `DevicePathConverter` is Windows interop living in Sensor.Providers; acceptable until LUAV.Windows exists.
