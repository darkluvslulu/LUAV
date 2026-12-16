# LUAV Foundry

Foundry is LUAV's continuous verification tool (`tools/LUAV.Foundry`). It answers, separately and with
evidence: did it **build**, did the **tests** pass, did the **service start and report healthy**, how did it
**perform**, and **is the machine protected** (currently: no — see Capabilities).

Foundry has no project references to LUAV: it observes LUAV only through processes and files.

## Commands

Run through the launcher, which copies Foundry out of its own build output first (so a cycle can rebuild
`tools/LUAV.Foundry`):

| Command | What it does |
|---|---|
| `./tools/foundry.ps1 cycle` | One verification cycle (below). Exit 0 only when the verdict is `Verified`. |
| `./tools/foundry.ps1 cycle --all` | Treat every project as affected. |
| `./tools/foundry.ps1 cycle --force` | Run even with no changes since the last cycle (rebuilds everything). |
| `./tools/foundry.ps1 cycle --category Security` | Run only tests with trait `Category=Security` (also Unit, Integration, Performance, Regression). Never eligible for last-known-good. |
| `./tools/foundry.ps1 cycle --no-runtime` | Skip launching the service (verdict at best `PassedPartial`). |
| `./tools/foundry.ps1 watch` | Run a cycle whenever watched sources change (2 s debounce). |
| `./tools/foundry.ps1 changes` | Changed files and affected projects since the last successful build. |
| `./tools/foundry.ps1 report` | Regenerate `.foundry/report.html`. |
| `./tools/foundry.ps1 lkg` | Show the last known-good pointer. |
| `dotnet run -c Release --project tools/LUAV.Foundry -- verify` | Fixed gates: restore, build, test, format, audit (CI). |

All output goes to `.foundry/` (git-ignored): `history/` (one JSON record per cycle), `runs/<cycle>/`
(test XML, service console log, isolated service data), `lkg/`, `state/`, `report.html`.

## A cycle

1. **Change detection.** SHA-256 of every watched source (`src/`, `tests/`, `tools/` code and project files,
   plus solution-level props, `global.json`, `.editorconfig`), compared with the snapshot of the **last
   successful build**. Changes from a failed cycle therefore stay "affected" until they build; a later
   unrelated edit cannot hide them. A separate end-of-cycle snapshot decides "nothing changed, skip".
2. **Affected projects.** Each changed file maps to its owning project; dependents are added transitively
   from `ProjectReference`s. A change outside any project affects everything.
3. **Build.** `dotnet build -c Release` of the minimal set of affected roots (MSBuild builds references
   incrementally), or the whole solution. Passed **only if** every invocation exited 0, none timed out and no
   `error` diagnostic was printed. Errors are parsed per project (code, message, file, line) and recorded.
4. **Tests.** Affected test projects first. If they pass, the unaffected ones run too ("completeness"), so a
   verified cycle has run every test. Each test executable runs with `-xml`; totals, skipped, duration and
   each failure's message come from that file. A suite with zero tests is `NoTests`, never `Passed`.
5. **Runtime.** The built `LUAV.Service.exe` is launched in Development mode with an isolated, disposable data
   directory under `.foundry/runs/<cycle>/runtime/` (never `%ProgramData%\LUAV`) and
   `--Luav:HealthSnapshotPath`, which makes the service write its own health report to a file every 5 s
   (off by default in every configuration file). Foundry checks:
   - the report came from **the launched process** (PID, application name and executable path match);
   - the report is fresh (newer than 3 intervals);
   - required components are Healthy (`storage`). Sensors may be Unavailable (e.g. not elevated): that is
     reported, not hidden, and is not a runtime failure;
   - the process did not exit; no `ERR`/`FTL` lines in its console log;
   - startup time = launch until the first report from that PID.
   A running process without a valid report is a failure.
6. **Performance.** Sampled every 0.5 s over the observation window (default 15 s): CPU % (normalised to all
   cores; first samples excluded as JIT), peak private bytes and working set, I/O read/write bytes
   (`GetProcessIoCounters`), lifetime; plus build and test durations.
7. **Regressions.** Compared with the median of the last 5 **verified** cycles on this machine (needs ≥3).
8. **Verdict.** `Verified` only if build Passed, a full (uncategorised) test run Passed with ≥1 test, and
   runtime Passed. `Failed` if any step failed. Otherwise `PassedPartial`.
9. **Last known-good.** Only a `Verified` cycle copies the service and desktop build outputs to
   `.foundry/lkg/<cycle>/` and atomically repoints `current.json` (3 copies kept). A failed cycle never
   touches it. Foundry never installs, deploys or starts an LKG build as the active protection service.
10. **Record and report.** Every cycle writes a JSON record (revision with `+dirty` when the tree differs
    from HEAD, configuration, environment without user/machine names, changes, each step, metrics,
    regressions, capabilities, failed checks) and regenerates the HTML dashboard.

## Regression tolerances (justification)

A metric regresses only if it exceeds the baseline by **both** a ratio and an absolute floor. These are noise
filters for a developer workstation, chosen from the observed variance of the first cycles (e.g. service
startup 516 ms warm vs 3077 ms cold); they are not product performance targets and will be revisited once
enough history exists to measure variance properly.

| Metric | Ratio | Floor | Reason |
|---|---|---|---|
| `runtime.startup_ms` | 1.5× | +500 ms | Cold vs warm disk cache alone varies several-fold. |
| `runtime.peak_private_mb` | 1.25× | +20 MB | Memory is stable run to run; 20 MB is above GC noise. |
| `runtime.avg_cpu_percent` | 2× | +1.0 pt | Idle CPU is near 0; ratios alone would flag noise. |
| `runtime.io_write_kb` | 2× | +512 KB | Idle writes are small; catches new periodic writers. |
| `tests.seconds` | 1.5× | +5 s | Test runs are short and parallel. |

Build time is recorded but not compared: it depends on how much of the solution a change affects.

## Test categories

xUnit traits `Category=...`: every test in `LUAV.Tests.Unit` is `Unit`, every test in `LUAV.Tests.Windows`
is `Integration`; classes add `Security` (IPC decoding, audit chain, event validation, architecture
boundaries, service option validation), `Regression` (fixed defects) or `Integration`. There are no
`Performance` tests yet: such a run reports `NoTests`.

## Limitations (current)

- **Shutdown is forced**: the service has no stop channel until IPC exists, so Foundry kills it and records
  "graceful shutdown not verified".
- Runtime checks cover the **service** only; the desktop app has no health mechanism and is not launched.
- No **resource-leak** or **hang** detection beyond the observation window, and no crash-dump capture.
- Security validation (EICAR end-to-end, quarantine, restoration, telemetry loss, ransomware fixtures) is
  listed in every record as `NotImplemented`/`UnitTestOnly` until those features exist.
- Static analysis runs as part of the build (analyzers, warnings as errors) and the `format` gate; there is no
  separate security scanner yet.
- Baselines are per machine and stored locally; CI runners start without history.
- The `+dirty` revision does not identify *which* uncommitted state was verified; the record's change list does.

## Telemetry stage (ADR-0019)

After the runtime check, a cycle runs `LUAV.Probe --sensors all --exercise` (own ETW session names, so an installed
service is not disturbed). The probe performs harmless controlled actions (a temp file, a volatile `HKCU` key, a
loopback TCP connection, `cmd.exe /c exit 0`) and Foundry records per sensor: started, time to running, events
delivered, dropped, provider-lost, rejected, filtered, final state, clean-stop time, and the probe's CPU and memory.

- **Elevated**: any sensor that does not start, misses its controlled action, loses events or does not stop cleanly
  fails the cycle (`telemetry: …` in failed checks).
- **Not elevated** (CI, normal dev shell): recorded as `NotVerified`; the run still checks that every sensor reported
  `Unavailable`. A sensor claiming to run without administrator rights fails the cycle.
- `--no-telemetry` skips the stage; `--telemetry-seconds <n>` sets its length (default 20).
- `LUAV.Foundry telemetry` runs only this stage and writes `.foundry/runs/telemetry-*/result.json`.

## Inspection stage (ADR-0020)

After the telemetry stage, the cycle runs `LUAV.Probe inspect-fixtures` and records the result as `inspection` in the
cycle record, with `inspection.json` under `runs/<id>/inspection`. Every fixture is harmless: generated PEs (clean,
anomalous, malformed), a tampered copy of a signed binary, 25 signed System32 executables inspected read-only (false
positives), EICAR in memory only, a local known-hash marker, YARA-X marker match, non-match and broken-rule rejection,
an archive entry limit, a compression-ratio bomb, a missing file, and a file modified mid-inspection.

* Recorded: engine version, rule-set version, expected and actual outcome per fixture, false positives, missed
  detections, inspection failures, rule-load failures, SHA-256/512 and YARA-X throughput, PE inspect and signature
  latency, cancellation latency, peak working set and CPU time of the probe.
* A verified fixture with the wrong outcome, a false positive or a missed detection fails the cycle. YARA-X fixtures
  without `third_party/yara-x/yara_x_capi.dll` are `NotVerified`: they do not fail the cycle and are never counted as
  passed.
* Regression gates: `inspection.pe_inspect_ms` (×2.0, floor 5 ms) and `inspection.cancel_ms` (×3.0, floor 100 ms).
  Both absorb disk-cache and timer jitter. Throughput is recorded but not gated (higher is better; the detector models
  lower-is-better only).
* These numbers describe this fixture set on this machine. They are **not** real-world detection accuracy.
* `--no-inspection` skips the stage.
