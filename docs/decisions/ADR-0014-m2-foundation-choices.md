# ADR-0014: M2 foundation choices

- Status: Accepted
- Date: 2026-12-15

## Context
M2 implemented the solution foundation. Several choices refine (not redesign) M1 decisions; they are
recorded here as required by the M2 instructions.

## Decisions

1. **Persistence interfaces live in `LUAV.Core.Persistence`**, implementations in `LUAV.Storage`.
   Consequence: `LUAV.Storage` → `LUAV.Core` (DEPENDENCY_MAP said Storage → Domain only). The engine
   depends on the interfaces, never on SQLite.
2. **`DevicePathConverter` moved to `LUAV.Windows`** (planned in M0 "when a second Windows consumer
   appears"; `ProcessPrivileges` is that consumer). `LUAV.Sensor.Providers` → `LUAV.Windows` is a new edge.
3. **Shared result model**: `Result` / `Result<T>` / `Error(Code, Message)` in `LUAV.Domain.Results` for
   expected failures (validation, storage constraint, IPC decode). Exceptions remain for programming errors.
   Analyser rules CA1716 and CA1000 disabled for this reason (see `.editorconfig`).
4. **Domain value objects validate on creation** (`FileIdentity`, `Confidence`, `EvidenceReference`,
   `DetectionResult`, `ScanRequest`): invalid instances cannot exist. A detection without evidence or an
   explanation cannot be constructed.
5. **Sensor registration**: real providers are registered in DI as `IEventSource`; planned and
   eligibility-gated sensors are `SensorDescriptor`s in `SensorRegistry`, always reported Unavailable.
   No stub `IEventSource` exists for an unimplemented sensor.
6. **Logging**: Serilog via `Serilog.Extensions.Hosting` behind `Microsoft.Extensions.Logging`; compact
   JSON (CLEF) files, daily rolling, 14 retained; source-generated `LoggerMessage` methods in hot paths.
7. **Configuration**: `Microsoft.Extensions.Hosting` options bound from `Luav` section, validated by
   `IValidateOptions` with `ValidateOnStart` — invalid configuration stops the service.
8. **Package line**: Microsoft.Extensions.* and Microsoft.Data.Sqlite pinned to **10.0.x** (matching the
   .NET 10 LTS runtime) although 11.0.x exists.
9. **SQLite practices**: STRICT tables, CHECK constraints, `PRAGMA user_version` migrations applied in
   transactions, `quick_check` on start, WAL + `synchronous=FULL`, refusal to open a newer schema,
   append-only audit table guarded by triggers **and** a SHA-256 hash chain (triggers alone do not stop
   direct file edits). Only metadata is stored: hashes, paths, rule ids — never file contents.
10. **Health history writes only on status change plus an hourly heartbeat**, to keep idle disk activity
    near zero.
11. **Tests**: split into `LUAV.Tests.Unit` (net10.0, no Windows dependency) and `LUAV.Tests.Windows`
    (net10.0-windows: providers, service, desktop, architecture). xUnit v3 on Microsoft Testing Platform
    (opted in via `global.json`); `dotnet test --solution LUAV.slnx`. Coverage collection (previously
    coverlet/VSTest) is not yet re-established on MTP.
12. **Foundry** starts as `tools/LUAV.Foundry`, a CLI running fixed gates (restore, build, test, format,
    audit) and recording each outcome to `.foundry/history`. Startup, runtime health and protection
    capability are recorded as `NotEvaluated` until IPC exists. CI runs the same command.
13. **Desktop** never elevates (`asInvoker` manifest) and references only `LUAV.Contracts`.

## Consequences
- Dependency map updated. Architecture tests enforce the new edges.
- `Detection` contains only SHA-256 hashing and the EICAR rule; it is not reachable from the desktop yet.
