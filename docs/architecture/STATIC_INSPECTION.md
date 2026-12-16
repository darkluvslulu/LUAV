# Static inspection engine (M5)

The static inspection engine (`LUAV.Detection.Inspection`) looks at a file without running it and returns a
structured, explainable result. It has no dependency on the UI, ETW, WESP, ETW-Ti, drivers, network access or any
single reputation provider. Windows-specific parts (Authenticode, file ids) are reached only through the
`ISignatureVerifier` and `IFileSystemInspector` interfaces in `LUAV.Domain.Inspection`, which `LUAV.Windows` implements.
Decision record: [ADR-0020](../decisions/ADR-0020-static-inspection-engine.md).

## Pipeline

```mermaid
flowchart TD
  A[Inspection request: full path] --> B[Validation<br/>fully qualified, not a device path,<br/>exists, not a directory, links resolved]
  B --> C[Open one handle<br/>FileShare.Read: writers denied]
  C --> D[Identity<br/>size, times, volume serial + 128-bit file id]
  D --> E[Hashing<br/>streamed SHA-256 + SHA-512, 64 KB prefix]
  E --> F[Format identification<br/>content magic first, extension only for text]
  F --> G[PE analysis] & H[Authenticode] & I[Archive inspection] & J[YARA-X scan]
  G & H & I & J --> K[Rules]
  K --> L[Stability check<br/>length, last-write, re-hash if shared, file id]
  L --> M[Verdict policy + confidence]
  M --> N[Result] --> O[(Persistence: inspections + inspection_detections)]
```

Every stage records `Completed`, `Failed`, `NotApplicable`, `Unavailable` or `LimitReached`, with its duration and
the reason. Nothing is skipped silently.

## File identity and races

* One handle is opened with `FileShare.Read`, so no other process can write while LUAV reads. If another process
  already has the file open for writing (sharing violation), LUAV reopens it shared, and the stability check then
  **re-hashes** the content.
* The stability check compares size, last-write time and the hash (when shared). In every mode it also checks that
  the path still exists and still resolves to the same volume and file id. With writers denied, Windows also refuses
  to rename any folder above the file, because the handle lacks `FILE_SHARE_DELETE`. Any difference makes the result `Incomplete`. All
  detections, findings, signature and PE data are cleared, because they may describe different bytes.
* Authenticode and YARA-X read through the same handle, so they see the bytes that were hashed. YARA-X scans a
  read-only memory map only when writers are denied. A shared file could be truncated, and a mapped page past the new
  end would crash the process inside native code. Shared files are therefore copied privately (up to 64 MB) and
  scanned from the copy, and larger shared files are `LimitReached`.
* Symbolic links and junctions are followed to their final target, and a weak `file.link-followed` finding records it.
  Directory scans (`FileScanner`) do not follow reparse points.
* Cloud placeholders (recall-on-access) are not hydrated: inspection fails with that reason.
* A stored hash is never treated as proof that the current content is the same; every inspection hashes again.

## Verdicts

| Verdict | Meaning |
|---|---|
| `Failed` | A foundational stage (validation, identity, hashing) failed: nothing reliable is known. |
| `Incomplete` | The file changed during inspection, or a stage failed or hit a limit, with no definitive detection. |
| `Malicious` | A definitive rule matched: a known-bad hash, the EICAR test file, or a YARA-X rule whose metadata says `verdict = "malicious"`. |
| `Suspicious` | A non-definitive detection: independent indicators, an invalid or revoked signature, a YARA-X match, or a detection inside an archive member. |
| `Unknown` | Exactly one strong indicator group. Recorded, not enough to call the file suspicious. |
| `Unsupported` | No structural analysis exists for this format and YARA-X did not run. |
| `Clean` | Every applicable stage completed and no indicators were found. Stages that are `Unavailable` (for example YARA-X not installed) are named in the reason. |

The order above is the order of precedence. The persistence outcome is recorded as its own stage and never changes
the verdict. A scan that could not finish is never `Clean`.

## Evidence and confidence

* A **finding** is either an observation ("section `.text` is writable and executable") or an analytical conclusion.
  Each belongs to a **group** that names the underlying indicator (`pe.packing`, `pe.entry-point`,
  `pe.writable-executable`, `pe.structure`, `pe.imports.malformed`, `archive.bomb`, `signature.*`, `yara.*`).
  Findings in one group are several representations of a single indicator and count once. For example, high-entropy
  code, an empty executable section and a resolver-only import table are all `pe.packing`.
* **Weak** findings are recorded but never counted: an overlay, a future timestamp, injection-capable imports
  (legitimate debuggers and installers use them), a missing signature, an untrusted signer, a followed link.
* `heuristic.independent-indicators` requires at least **two distinct non-weak groups**. Its confidence is 0.40 for
  two groups, plus 0.10 for each further group, capped at **0.70**. A heuristic never reaches the confidence of a
  definitive match.
* Signature integrity: invalid (hash mismatch) gives 0.6, revoked gives 0.7. A valid signature removes no other evidence:
  signed software can be malicious, and unsigned software is not malicious by default.
* YARA-X: rule metadata (`verdict`, `severity`, `confidence`, `category`, `description`) drives the detection. Without
  metadata a match is suspicious at 0.5.
* Every detection lists evidence that resolves inside the same result: an `InspectionFinding` id, `FileContent` (the
  file's SHA-256) or `ArchiveMember` (a member's scan id). `M5AuditTests` asserts this; before the M5 audit, hash,
  EICAR and member evidence did not resolve.

These numbers are a documented, deterministic starting point, not a calibrated probability. Calibration needs a
labelled corpus in a VM (roadmap).

## PE parser

`PeParser` reads through a bounds-checked `ByteSource`, never the whole file, and never trusts an offset or a count.
Caps: 96 sections, 1,024 import libraries, 65,536 imported functions, 4,096 exports, entropy over at most 32 MB per section and min(64 MB, 2 × file size) in total (section ranges can overlap). A section is executable only if it has `IMAGE_SCN_MEM_EXECUTE`; `CNT_CODE` alone does not count.
It parses DOS, PE signature, COFF, the optional header (PE32 and PE32+), sections (permissions, sizes, alignment,
entropy, overlaps), imports and exports, resources (presence), the debug directory (CodeView PDB path), the certificate
table (bounds and structure), overlay size and the timestamp. A structural impossibility is an anomaly, not an
exception. A missing PE signature or an unknown optional-header magic is a fatal parse result, reported as the
`pe.malformed` finding. The parser is fuzzed by 6,000 deterministic random mutations and truncations in the unit tests.

## Authenticode

`AuthenticodeVerifier` calls `WinVerifyTrust` (WINTRUST_ACTION_GENERIC_VERIFY_V2) with the inspection handle. It
checks the embedded signature first. If there is none, it looks the file hash up in the system catalogs (`CryptCATAdmin*`
with SHA-256, then SHA-1) and verifies the catalog member. Results map to `Valid`, `Invalid` (bad digest or malformed
signature), `NotSigned`, `Revoked`, `Untrusted` (untrusted root, chain error, explicit distrust), `Expired`,
`Unavailable` or `Incomplete`. The publisher, issuer, thumbprint and countersignature timestamp come from the trust
provider's state.

Revocation runs in **cache-only** mode by default, so the service makes no network calls. If revocation status is not
available, LUAV verifies everything else with revocation off and reports `RevocationChecked = false` with the reason.
It never claims an online check that did not happen.

## Archives

ZIP (and OOXML containers) and gzip are inspected **in memory only**. Nothing is extracted to disk. The limits are:
nesting depth 3, 10,000 members, 64 MB per member, 512 MB in total across all nesting levels, a 200:1 compression ratio
(checked for members of 1 MB or more), and 60 s. Before a ZIP is opened, its end record (including ZIP64) is read, and a
central directory over 16 MB, or with more than 4 × the member limit, is refused unopened. .NET would otherwise load
all of it into memory. Unsupported compression methods and read errors fail the stage instead of the inspection. Members that decompress beyond their declared size are refused.
Encrypted members, path-traversal names and corrupt archives are reported. Reaching any limit makes the archive stage
`LimitReached`, so the result cannot be `Clean`. Detections in members roll up to the archive as
`archive.member-detection`, with the member's scan id as evidence.

## Formats

| Format | Identified by | Analysis |
|---|---|---|
| PE (EXE, DLL, SYS) | `MZ` + PE structure | Full PE analysis + Authenticode |
| ZIP, OOXML, gzip | Magic | Member inspection (recursive, bounded) |
| PowerShell, batch, JavaScript, VBScript | Text + extension | Authenticode where applicable (PS1, JS, VBS); YARA-X; no script semantics yet |
| PDF, RTF, OLE (legacy Office), 7z, RAR, CAB | Magic | Format identified; **no structural analysis** (YARA-X only; otherwise `Unsupported`) |
| Other text or binary | — | Hash, rules, YARA-X |

Scripts and archive contents are never executed.

## YARA-X

The engine calls the official YARA-X C API (`yara_x_capi.dll` v1.25.0, BSD-3-Clause) through `LibraryImport`. The
library is loaded only from an exact configured path. It is not bundled or committed; see
[BUILDING.md](../development/BUILDING.md) for the pinned download and SHA-256. Rules come only from a configured local
directory of reviewed `.yar` files; LUAV never downloads rules. A rule set is compiled in full before it is activated.
A failed compile returns the compiler errors and leaves the active set in place. The rule-set version is a hash of the
sorted rule file names and contents. Scans have a timeout (30 s), a per-pattern match cap and caps on matches and
metadata, and they check cancellation before each scan. Files over 256 MB are not YARA-scanned (`LimitReached`).
Without the library, the YARA stage is `Unavailable` and is named in every result.

## Persistence

Schema v2 adds `inspections` (one row per file or archive member, with `parent_scan_id`) and `inspection_detections`.
They store hashes, size, format, verdict, confidence, reason, engine and rule-set versions, timestamps, stage outcomes,
findings, signature JSON and detection evidence. File content is never stored. Archive members are written in the same
transaction (up to 10,000 rows). If a result has more rows, the rest are not stored, and the store reports
`storage.inspection.partial`, so the Persistence stage is `Failed` rather than silently incomplete.

## Performance (this machine, 2026-12-16)

| Measurement | Result | Source |
|---|---|---|
| SHA-256 | ≈505 MB/s (32 MB in 63.4 ms) | BenchmarkDotNet |
| SHA-512 | ≈560 MB/s (32 MB in 57.1 ms) | BenchmarkDotNet |
| PE parse (small image, with entropy) | 5.4 µs, 4.9 KB allocated | BenchmarkDotNet |
| Authenticode (embedded, cache-only revocation) | 4.6 ms | BenchmarkDotNet |
| Full inspection of a small PE on disk | 4.0 ms, 15 KB allocated | BenchmarkDotNet |
| YARA-X scan (1 rule, 64 MB random data) | ≈7,400 MB/s | Foundry fixtures |
| Cancellation of a 128 MB hash | 1.7 to 3.6 ms | Foundry fixtures |
| Streamed hashing of a 128 MB file | 440 to 500 MB/s | Foundry fixtures |

The fixture run's peak working set (≈200 to 270 MB) comes from that run's own 128 MB and 64 MB test buffers, not the
engine. The engine streams files in 1 MB buffers. YARA-X maps the file rather than reading it into memory.
Benchmark reports: [m5-static-inspection.md](../performance/baselines/m5-static-inspection.md).

## Limitations

* No script semantics (deobfuscation, AMSI), no PDF, OLE or RTF parsing, no 7z, RAR or CAB extraction.
* No reputation service and no cloud lookups. The hash list is a local, reviewed file only.
* Heuristic confidence is not calibrated against a labelled corpus. Fixture results are not real-world accuracy.
* The service has no on-demand scan command yet. The control pipe is read-only (ADR-0017). Inspection runs through
  the probe, Foundry and tests, and is wired into the service with persistence and health. A scan command
  needs the Operate role design.
* The YARA-X DLL is not Authenticode-signed upstream. Integrity relies on the pinned release SHA-256.
