# LUAV Architecture (authoritative)

- Status: Accepted (M1), component states updated M2, 2026-12-15. Supersedes `INITIAL_ARCHITECTURE.md` (kept as the M0 snapshot).
- Tags: **[Exists]** implemented and tested · **[Contract]** interface defined, no implementation ·
  **[Planned]** design only.

| Document | Covers |
|---|---|
| [DEPENDENCY_MAP.md](DEPENDENCY_MAP.md) | Authoritative project/assembly dependencies and enforcement |
| [SENSOR_CONTRACTS.md](SENSOR_CONTRACTS.md) | Event model, sensor interfaces, health, loss, capability |
| [DETECTION_PIPELINE.md](DETECTION_PIPELINE.md) | Stage contracts and failure behaviour |
| [SERVICE_AND_IPC.md](SERVICE_AND_IPC.md) | Privilege boundary, IPC authentication, authorisation, audit |
| [../security/THREAT_MODEL.md](../security/THREAT_MODEL.md) | Attack-technique threat model |
| [../decisions/](../decisions/README.md) | ADRs 0001–0013 |
| [../roadmap/IMPLEMENTATION_ROADMAP.md](../roadmap/IMPLEMENTATION_ROADMAP.md) | Milestones and acceptance criteria |

## Layers

```mermaid
flowchart TB
  subgraph Presentation["Presentation (user, unprivileged)"]
    Desktop["LUAV.Desktop<br/>Avalonia · MVVM [Exists: shell]"]
  end
  subgraph Boundary["Boundary"]
    Contracts["LUAV.Contracts<br/>IPC message format [Exists]; transport [Planned M3]"]
  end
  subgraph Privileged["Privileged host (LocalSystem service)"]
    Service["LUAV.Service<br/>host, DI, logging [Exists]; IPC [Planned M3]"]
    Providers["LUAV.Sensor.Providers<br/>ETW, EventLog [Exists: process]"]
    Windows["LUAV.Windows<br/>path conversion, privileges [Exists]"]
    Storage["LUAV.Storage<br/>SQLite, migrations, audit chain [Exists]"]
  end
  subgraph Engine["Engine (platform-neutral, no I/O dependencies)"]
    Detection["LUAV.Detection<br/>hashing, EICAR [Exists]"]
    Intelligence["LUAV.Intelligence [Planned]"]
    Core["LUAV.Core<br/>health, lineage [Exists]"]
    SensorContracts["LUAV.Sensor.Contracts [Exists]"]
    Domain["LUAV.Domain [Exists]"]
  end
  Desktop -->|named pipe| Service
  Desktop --> Contracts
  Service --> Contracts
  Service --> Providers & Windows & Storage & Detection & Intelligence
  Providers --> Core
  Detection & Intelligence --> Core
  Core --> SensorContracts --> Domain
  Contracts --> Domain
```

## Separation requirements and where each lives

| Concern | Lives in | Must not depend on |
|---|---|---|
| Domain models | LUAV.Domain | anything but the BCL |
| Contracts / interfaces | LUAV.Sensor.Contracts, LUAV.Contracts | providers, storage, UI |
| Detection logic | LUAV.Detection | ETW, SQLite, Avalonia, Win32 |
| Behavioural intelligence | LUAV.Intelligence (+ Core lineage) | ETW, SQLite, Avalonia, Win32 |
| Windows integrations | LUAV.Windows | UI |
| Telemetry providers | LUAV.Sensor.Providers | engine internals beyond contracts/Core health |
| Privileged host | LUAV.Service | Avalonia |
| Presentation | LUAV.Desktop | Service, Providers, Storage, Windows |
| Persistence | LUAV.Storage | Avalonia, providers |
| Dev/verification tooling | tools/*, LUAV.Foundry | (product code must not depend on tooling) |

Enforcement: `tests/LUAV.Tests/ArchitectureTests.cs` checks assembly references for every engine
assembly; new engine assemblies must be added to it when created.

## Runtime view

```mermaid
sequenceDiagram
  participant ETW as Windows ETW
  participant P as Provider (IEventSource)
  participant Pipe as Pipeline (bounded)
  participant E as Detection + Intelligence
  participant S as Storage
  participant D as Desktop
  ETW->>P: native event
  P->>P: normalise, sequence, health
  P->>Pipe: SensorEvent (drop+count if full)
  Pipe->>E: validated, enriched event
  E->>S: findings + pinned evidence
  E-->>D: alert (via service IPC push)
  D->>Pipe: (never) — Desktop has no path into the pipeline
```

## Key properties

1. Visibility is a first-class output: every provider exposes capability, health, drop and loss counts.
2. Findings ≠ verdicts: detection emits evidence-backed findings; Intelligence aggregates to alerts.
3. Privilege lives only in the service; the desktop is a remote control with an audited, allow-listed
   command set.
4. No restricted capability on the critical path (ADR-0004); no kernel code (ADR-0013).
