# ADR-0005: .NET and language strategy

- Status: Accepted
- Date: 2026-12-15

## Context
ADR-0001 fixed .NET 10 for the foundation. M1 must state the language policy for the whole product,
including where native code is allowed.

## Decision
- C# on .NET 10 (LTS) for all product code; nullable enabled, warnings as errors, analysers at
  latest-recommended (ADR-0001).
- Engine assemblies target `net10.0` (platform-neutral, testable anywhere); Windows integrations target
  `net10.0-windows`.
- Native interop via source-generated `LibraryImport` only, isolated in Providers/Windows assemblies.
- Native code (C/C++/Rust) only where a dependency is native (YARA-X), consumed through its C API,
  never written in-house for the service unless an ADR justifies it.
- Native AOT: evaluate for the service in M2 (startup/memory); not assumed. TraceEvent's AOT
  compatibility is unverified.
- Upgrade policy: stay on the current LTS; move to the next LTS within 6 months of release after CI passes.

## Alternatives
Rust/C++ service core: better control over memory, but splits the team's tooling and slows delivery;
revisit only if measured overhead (M2) misses targets.

## Consequences
GC pauses and baseline runtime memory count against the 150 MB target; measured in M2.
