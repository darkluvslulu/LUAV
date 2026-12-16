# Architecture Decision Records

Naming: `ADR-NNNN-short-kebab-title.md`, numbered sequentially, never renumbered.
Status values: Proposed, Accepted, Superseded by ADR-NNNN, Deprecated.
Copy [ADR-TEMPLATE.md](ADR-TEMPLATE.md) for a new record. Superseded records are kept, not deleted.

| ADR | Title | Status |
|---|---|---|
| [0001](ADR-0001-foundation.md) | Foundation: runtime, build policy, initial project boundaries | Accepted |
| [0002](ADR-0002-etw-process-sensor.md) | Standard ETW Kernel-Process sensor via TraceEvent | Accepted |
| [0003](ADR-0003-process-lineage.md) | Process lineage tracking and device path conversion | Accepted |
| [0004](ADR-0004-no-restricted-capability-dependency.md) | Restricted Windows capabilities: no dependency, gating model | Accepted (amended M1) |
| [0005](ADR-0005-dotnet-and-language-strategy.md) | .NET and language strategy | Accepted |
| [0006](ADR-0006-avalonia-and-mvvm.md) | Avalonia UI with MVVM | Accepted, spike pending |
| [0007](ADR-0007-sensor-abstraction.md) | Sensor abstraction v1 | Accepted, implemented |
| [0008](ADR-0008-detection-pipeline.md) | Detection pipeline | Accepted (design) |
| [0009](ADR-0009-service-architecture.md) | Privileged service architecture | Accepted (design) |
| [0010](ADR-0010-ipc.md) | Local IPC between desktop and service | Accepted (design), open questions |
| [0011](ADR-0011-persistence.md) | Persistence | Accepted (design) |
| [0012](ADR-0012-testing-strategy.md) | Testing and validation strategy | Accepted |
| [0013](ADR-0013-kernel-development-policy.md) | Kernel development policy | Accepted |
| [0014](ADR-0014-m2-foundation-choices.md) | M2 foundation choices (results, persistence interfaces, logging, tests, Foundry) | Accepted |
| [0015](ADR-0015-foundry-verification-cycle.md) | Foundry verification cycle (change detection, runtime health, last known-good) | Accepted |
| [0016](ADR-0016-standard-etw-process-telemetry.md) | Standard ETW process telemetry: identity, enrichment, health, flush, restricted capabilities | Accepted |
| [0017](ADR-0017-service-ipc-install-supply-chain.md) | Control pipe transport, service installation, supply-chain locking | Accepted |
| [0018](ADR-0018-licensing.md) | Licensing: AGPL-3.0-only with commercial dual licence, CLA, trademark policy | Accepted |
| [0019](ADR-0019-etw-sensor-providers.md) | Shared ETW sensor engine; file, registry, network and image-load providers; Foundry telemetry stage | Accepted |
| [0020](ADR-0020-static-inspection-engine.md) | Static inspection engine, Authenticode, YARA-X C API integration, verdict policy, Foundry inspection stage | Accepted |
| [0021](ADR-0021-intelligence-correlation-engine.md) | Intelligence and behavioural correlation engine: project boundary, ordering, identity, assessment, alerts | Accepted |
