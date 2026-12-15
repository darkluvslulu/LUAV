# ADR-0015: Foundry verification cycle

- Status: Accepted
- Date: 2026-12-15

## Context
The owner's M3 instruction made Foundry a continuous verification system: change detection, incremental
build, tests, application launch and health check, performance measurement, regression detection and a
last-known-good build, with results traceable to executed operations.

## Decisions
1. **Foundry stays outside the product graph** (no project references). It runs `dotnet` and the built
   executables as child processes and reads their output files.
2. **Runtime health comes from the service itself**, through an opt-in health snapshot file
   (`Luav:HealthSnapshotPath`, null by default) carrying the writer's PID, executable path and version. This
   is an interim mechanism until the IPC `GetHealth` query exists (roadmap M3 service/IPC work); Foundry will
   then switch to IPC and the file option can be removed. Rejected: treating a live process as healthy;
   reading the SQLite health history (Foundry would need SQLite and the schema).
3. **Test results come from xUnit XML** produced by running each test executable natively (`-xml`), not from
   console text. Categories are xUnit traits.
4. **Change detection is content-hash based and anchored on the last successful build**, so failing changes
   cannot be masked by later unrelated edits.
5. **Only fully verified cycles promote last-known-good**; promotion copies outputs and swaps a pointer
   atomically. Foundry never installs or deploys.
6. **Regression tolerances are ratio-and-floor heuristics** documented in `docs/development/FOUNDRY.md`, not
   product targets.
7. **The dashboard is a static HTML file** generated from cycle records (no server, no scripts), using the
   LUAV design tokens. A dedicated Avalonia Foundry UI was deferred: the HTML view meets the display
   requirements without another desktop app to maintain.
8. **`tools/foundry.ps1`** publishes Foundry to `.foundry/tool` before running it, so a cycle can rebuild
   Foundry's own project without locking its output.

## Consequences
- The service gained one opt-in option and a writer; production configuration is unchanged.
- Foundry's runtime check stops the service forcibly until IPC provides a stop/health channel.
