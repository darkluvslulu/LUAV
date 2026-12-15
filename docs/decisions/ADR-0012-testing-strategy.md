# ADR-0012: Testing and validation strategy

- Status: Accepted
- Date: 2026-12-15

## Decision
| Layer | Tooling | Runs |
|---|---|---|
| Unit (pure logic, normalisers, rules) | xUnit | every CI run |
| Architecture (dependency rules) | xUnit reflection tests | every CI run |
| Windows integration (needs admin: live ETW, service install, IPC) | separate test project, trait `RequiresAdmin` | elevated CI job or disposable VM |
| Detection regression | fixture corpus (EICAR, benign simulators, PoCs with benign payloads) | VM only |
| False-positive | clean-workload corpus (installs, builds, games, sync/backup) | VM, scheduled |
| Performance | BenchmarkDotNet micro-benchmarks + service resource sampling | M2 onwards, baselines tracked |
| Security | IPC fuzzing, parser fuzzing (SharpFuzz to evaluate), dependency audit | M3/M4 onwards |

- No live malware on the dev host or in hosted CI. VM snapshots are reverted after every run.
- A test that cannot run (missing admin/VM) is reported as skipped with reason, never as passed.
- xUnit v2 → v3 migration scheduled with the test-project split (M1-impl).

## Consequences
Admin/VM tests need infrastructure that does not exist yet (prerequisite P2 in the roadmap).
