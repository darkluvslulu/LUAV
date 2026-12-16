# ADR-0020: Static inspection engine and YARA-X integration

* Status: Accepted
* Date: 2026-12-16
* Milestone: M5

## Context

M5 requires real static file inspection: identity and hashing that survives races, a safe PE parser, genuine
Authenticode verification, YARA-X, archive inspection with resource limits, evidence-backed verdicts that never collapse
an unfinished scan into "clean", persistence, and Foundry regression fixtures. The M2 `FileScanner` ran prefix-only
content rules (`IContentRule`, `EicarRule`) and reported only Completed or not.

## Decision

1. **Engine in `LUAV.Detection`**, platform-neutral (`net10.0`). Windows parts sit behind `ISignatureVerifier` and
   `IFileSystemInspector` in `LUAV.Domain.Inspection`, implemented in `LUAV.Windows` (`AuthenticodeVerifier`,
   `FileSystemInspector`). The engine runs, and is tested, without them, and reports those stages `Unavailable`.
2. **Single-handle inspection** with writers denied, and a final stability check (size, time, re-hash when shared,
   path, file id). A change invalidates the result and clears its detections.
3. **Own PE parser** (no third-party dependency) over a bounds-checked `ByteSource`, with hard caps. Fuzzed in CI
   through unit tests.
4. **Authenticode via `WinVerifyTrust`**, embedded signature first, then the system catalogs. Revocation is cache-only by
   default and reported honestly when not checked.
5. **YARA-X via its official C API** (`yara_x_capi.dll`), bound with `LibraryImport` and source-generated marshalling,
   loaded from an exact path (`NativeLibrary.Load`), never from the search path. Alternatives considered:
   * *Building from source with Rust*: no Rust toolchain on the build hosts, and the build would be slow. The official
     prebuilt C API release is the supported route.
   * *A third-party .NET wrapper package*: none is maintained against the current YARA-X API, and it would add an
     unaudited dependency.
   * *Shelling out to the `yr` CLI*: a process per scan, output parsing, and weaker cancellation and limits.
   The DLL is **not committed**. A developer or installer fetches the pinned release
   (`yara-x-capi-v1.25.0-x86_64-pc-windows-msvc.zip`, SHA-256
   `62a4072ffea85875f3df15a7c7dca1a115b4bc4db0fd54896e11bd8efa6881c1`) and extracts only `yara_x_capi.dll`
   (SHA-256 `0af2b63697279e8cc49cd79541d8fb2709affcb07304f6097021d5392bdbf6b3`) to `third_party/yara-x/`. Rules are
   local, reviewed files. A failed compile never replaces the active set.
6. **Verdict policy with explicit precedence** (Failed, Incomplete on change, Malicious, Incomplete, Suspicious, Unknown,
   Unsupported, Clean) and evidence groups, so that duplicate representations of one indicator count once. Confidence
   for the heuristic is capped at 0.70 (methodology in STATIC_INSPECTION.md).
7. **`FileScanner` delegates to the engine** with bounded parallelism (4) and keeps its `ScanResult` contract.
   Directory scans no longer report `Completed` when any file was `Incomplete`, `Unsupported` or `Failed`.
   `IContentRule` and `EicarRule` were removed: their behaviour is in `EicarContentRule` and the `IStaticRule`
   interface, which adds a descriptor (id, name, version, description, category, severity, evidence requirement) and
   applicability conditions. Their tests were ported.
8. **Persistence**: schema v2 (`inspections`, `inspection_detections`). No file content is stored.
9. **Service wiring**: `LUAV.Service` now references `LUAV.Detection` (allowed by the dependency map; the desktop
   still may not). `StaticInspectionComponent` builds the engine from `Luav:Inspection` settings and reports itself as a
   health component (`static-inspection`), `Degraded` with reasons when YARA-X or a configured list is missing.
10. **Foundry inspection stage** runs `LUAV.Probe inspect-fixtures` (harmless generated fixtures, signed system
    binaries read-only, EICAR in memory) and records engine and rule-set versions, expected and actual outcomes, false
    positives and misses *within the fixture set*, and timings. A verified fixture with the wrong outcome fails the
    cycle. YARA-X without its library is `NotVerified`, not passed.

## Consequences

* `DetectionResult` gained `Category` (default `general`). `ScanResult` gained `Inspections`.
* The engine's version (`luav-static/1`) and the rule-set version (built-in rule versions, hash-list hash, YARA
  rule-set hash) are stored with every result.
* CI runners do not have the YARA-X DLL, so YARA-X tests skip there with the reason. They run on developer machines
  where the DLL has been installed and verified.
* Remaining work: an on-demand scan command over IPC (needs the Operate role), script and document parsers, a labelled
  clean corpus of 1,000 files or more in a VM for false-positive measurement, and calibration.

## Amendment: M5 audit (2026-12-16)

The audit ([M5_AUDIT.md](../security/M5_AUDIT.md)) changed these points of the decision.

* **YARA-X input.** YARA-X maps the file only when writers are denied. When the file is shared, it scans a private
  copy (up to 64 MB) instead, because a mapped page truncated by another process ends the process inside native code.
* **PE executable flag.** A section counts as executable only if it has `IMAGE_SCN_MEM_EXECUTE`.
* **Entropy reads.** These are budgeted across the whole image, because section ranges can overlap.
* **ZIP central directory.** Its size is checked from the end record before the archive is opened.
* **Evidence.** A new `ArchiveMember` evidence kind was added. Hash and EICAR evidence now cite the file's SHA-256
  (`FileContent`).
* **Malformed Authenticode signatures.** These are classified Invalid from an explicit list of codes. Other
  `0x8009xxxx` provider errors stay Incomplete.
* **Storage.** It reports `storage.inspection.partial` when the row cap drops archive members.
