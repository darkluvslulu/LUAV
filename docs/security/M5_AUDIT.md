# M5 security and correctness audit

- **Date:** 2026-12-16
- **Scope:** the static inspection engine shipped in commit `64fab76`, plus a check that M4 telemetry still works.
- **Method:** the source code was read directly; the docs were not taken as evidence. Each suspected defect was first
  reproduced by a test that failed against the unfixed code. It was then fixed, and the test re-run.
- **Regression tests:** `tests/LUAV.Tests.Unit/M5AuditTests.cs` and `AuthenticodeClassificationTests`.
  `YaraXIntegrationTests.File_open_for_writing_elsewhere_is_scanned_from_a_copy` is in `tests/LUAV.Tests.Windows`.

## Summary

| # | Area | Result | Notes |
|---|---|---|---|
| 1 | PE parser memory safety and malformed input | **PASS after fixes** | Bounds checks were sound. Two defects fixed: CNT_CODE counted as executable (A1), and entropy reads amplified by overlapping sections (A2). |
| 2 | File identity and TOCTOU | **PASS after fix** | YARA-X mapped a file that another process could truncate, which could crash the process (A6). Also hardened: the identity stage catch, and an always-on path re-check. |
| 3 | Authenticode correctness | **PASS after fix** | Malformed-signature codes were never classified Invalid (A9). |
| 4 | YARA-X authenticity and rule loading | **PASS** | Real native calls; no defects found. |
| 5 | False positives | **PASS (fixture set only)** | 0 of 25 signed System32 binaries. The A1 fix removes one false-positive path. This is not real-world accuracy. |
| 6 | Detection evidence quality | **PASS after fixes** | Evidence ids that pointed at nothing were fixed (A4). Long names no longer break detections (A5). |
| 7 | Cancellation and resource limits | **PASS after fix** | Entropy now checks for cancellation between chunks (A2). |
| 8 | Archive expansion attacks | **PASS after fixes** | Oversized ZIP central directories are refused before they are opened (A7). The gzip budget is honoured, and read errors are contained. |
| 9 | Database integrity | **PASS after fix** | Members past the cap are no longer silently dropped (A8). Foreign keys are enforced. |
| 10 | Performance regressions | **PASS** | Foundry cycle Verified; no regressions flagged. |
| 11 | M4 telemetry preserved | **PASS** | All 5 live ETW tests pass with administrator rights. |

Not implemented, and unchanged by this audit: script, document and Office analysis; 7z, RAR and CAB contents; a
reputation service; a scan command over IPC; calibrated confidence scores; a long fuzz run. See
[STATIC_INSPECTION.md](../architecture/STATIC_INSPECTION.md).

## Defects found and fixed

| Id | Severity | Defect | Fix | Test |
|---|---|---|---|---|
| A1 | Medium (false positives) | `PeSection.Executable` included `IMAGE_SCN_CNT_CODE`. A writable "contains code" section without `MEM_EXECUTE` was reported as writable and executable, and fed into the entry-point and packing checks. | `MEM_EXECUTE` only. | `Code_flag_without_execute_permission_is_not_executable` |
| A2 | Medium (DoS) | Entropy was measured per section with no total budget. 90 sections all pointing at the same 2 MB caused 189 MB of reads, and cancellation was only checked between sections. | Total budget `min(64 MB, 2 × file size)`; cancellation checked between 64 KB chunks. | `Entropy_reads_are_budgeted_across_overlapping_sections` |
| A4 | Low (traceability) | Hash, EICAR and archive-member evidence used ids that matched nothing in the result. | Hash and EICAR now cite `FileContent` with the file's SHA-256. Archive members cite a new `ArchiveMember` evidence kind with the member's scan id. | `Every_detection_references_evidence_that_exists_in_the_result` |
| A5 | Low (robustness) | A hash-list name over about 480 characters, or a long YARA rule namespace or name, exceeded the 512-character evidence limit. The rule threw, and a definitive match came out as Incomplete. | Names and notes are clipped. | `Long_hash_list_names_do_not_break_the_detection` |
| A6 | **High (crash)** | When writers could not be denied, YARA-X scanned a memory mapping of the file. If another process truncated the file, native code read an unbacked page and the process ended (in-page error, not a .NET exception). Mapping failures also escaped the inspection. | Map only when writers are denied. Otherwise scan a private copy, up to 64 MB, and report LimitReached above that. Mapping exceptions become a Failed YaraScan stage. `MaxYaraBytes` is clamped to `int.MaxValue`. | `File_open_for_writing_elsewhere_is_scanned_from_a_copy` (Windows) |
| A7 | Medium (memory) | .NET loads the whole ZIP central directory when the archive is opened, before LUAV's entry limit applies. | The end record (including ZIP64) is read first. A directory over 16 MB, or over 4 × `MaxArchiveEntries` entries, is LimitReached without being opened. `NotSupportedException` and `IOException` become a Failed stage. The gzip budget result is now checked. | `Oversized_central_directory_is_refused_before_it_is_read`, `Unsupported_compression_method_is_reported_not_thrown` |
| A8 | Low (integrity) | Rows past the 10,000 cap were silently not stored, and the result was reported as stored. | Returns `storage.inspection.partial`, so the Persistence stage is Failed. | `Storage_reports_members_it_did_not_store` |
| A9 | Medium (correctness) | `code & 0xFFFF_0000` promotes the negative `int` to `long`, so the malformed-signature branch could never match. Malformed signatures came out as Incomplete instead of Invalid. | An explicit list: ASN.1 errors, `CRYPT_E_BAD_ENCODE` and `CRYPT_E_BAD_MSG`. Other `0x8009xxxx` codes (file, key and provider errors) stay Incomplete. Classification moved to `AuthenticodeVerifier.Classify`. | `Trust_provider_codes_map_conservatively` |

## Investigated, not a defect

- **Parent-folder rename while writers are denied.** The file is held without `FILE_SHARE_DELETE`, and Windows then
  refuses to rename any folder above it. A test now pins this behaviour
  (`Parent_folder_cannot_be_renamed_while_the_file_is_held_with_writers_denied`). As cheap extra protection, the path
  is now re-resolved to the inspected file id in every mode, not only shared mode.
- **Foreign keys.** These are enabled on every connection (`ForeignKeys = true`), and a test confirms orphan detection
  rows are rejected.

## Area notes

1. **PE parser.**
   - Every read goes through `ByteSource`, which checks bounds against a length fixed when the file was opened.
   - Section, import, export and anomaly counts are capped.
   - The existing 6,000-mutation fuzz test still passes.
   - `RvaToOffset` trusts `SizeOfHeaders`, but only within the file's bounds, so it cannot read out of range.
2. **File identity.**
   - In stable mode the file is opened with writers denied, and hashing, parsing, signature checking and YARA all use
     that one handle. In shared mode the file is re-hashed afterwards.
   - In both modes, after inspection: the size and last-write time are re-checked, and the path is re-resolved to the
     same volume and file id.
   - Any change discards the detections and gives an Incomplete result.
3. **Authenticode.**
   - It uses the real `WinVerifyTrust` (`GENERIC_VERIFY_V2`): embedded signature first, then the system catalog.
   - Revocation is checked from cache only, by default. If revocation status is unavailable, the file is re-verified
     without revocation and reported with `RevocationChecked = false`; it is never claimed as checked.
   - Invalid and Revoked signatures produce a non-definitive detection. Untrusted and unsigned are weak findings only.
4. **YARA-X.**
   - Real `yara_x_capi` v1.25.0, loaded by its exact path. The DLL's SHA-256 is pinned in ADR-0020. The DLL is not
     Authenticode-signed by its maintainers.
   - Rules compile into a new set, which replaces the active one under a write lock only when the compilation succeeds,
     so a failed load keeps the previous set.
   - Scan limits: timeout, 1,000 matches per pattern, 256 matches, 32 metadata entries of up to 512 characters each.
   - Callbacks copy data out while the native pointers are still valid.
   - Not changed, but noted: `include` statements are not disabled (`YRX_DISABLE_INCLUDES` is not passed). An include
     can read only files the service account can read, and rule folders must stay administrator-only. See Remaining risks.
5. **False positives.**
   - Inspection fixtures: 0 false positives and 0 missed detections out of 15.
   - Live clean set: 0 false positives out of 25 signed System32 binaries.
   - Single indicators never decide a verdict. The verdict needs two independent non-weak groups, and its confidence is
     capped at 0.70.
6. **Evidence.**
   - Every detection's evidence now resolves to a finding, the file's SHA-256 or an archive member in the same result.
   - Every reported detection comes from implemented logic: hash list, EICAR content, YARA-X match, signature result,
     PE structure or archive member.
   - The built-in EICAR hash and the EICAR content rule are detections by convention, labelled `test-file` with
     Informational severity.
7. **Cancellation and limits.** These cover file size, YARA-X input size, entropy bytes, archive depth, member count,
   member size, total size, compression ratio, time limit and central-directory size. The cancellation test shows a
   256 MB hash stopped within milliseconds.
8. **Archives.**
   - Nothing is written to disk, and nested archives are inspected in memory under one shared budget.
   - Residual risk: each nesting level keeps its member's buffer, up to `MaxArchiveEntryBytes`, so peak memory is up to
     depth × that limit. The defaults bound this.
9. **Database.**
   - The result and its members are written in a single transaction, which is rolled back on a SQLite error.
   - Migrations run inside transactions, and `quick_check` runs on open.
   - A database whose schema is newer than the build is refused.
10. **Performance.** Foundry cycle measurements, on this PC:

    | Metric | Value |
    |---|---|
    | SHA-256 | 456 MB/s |
    | SHA-512 | 501 MB/s |
    | PE inspection | 3.66 ms |
    | Signature verification | 4.52 ms |
    | YARA-X | 7,549 MB/s |
    | Cancellation | 3.4 ms |

    No regression was flagged against the stored baseline. Hashing fell about 10%, which is within the noise tolerance.
    BenchmarkDotNet was not re-run.
11. **M4.**
    - All 5 live ETW tests pass in an elevated run: process, image load, file, registry and network.
    - All M4 unit tests pass unchanged.

## Verification run

- **Build:** solution Release, 0 errors, 0 warnings.
- **Full test suite:** 434 tests; 429 passed, 0 failed. The 5 skipped tests are the live ETW tests, which need
  administrator rights.
- **Live ETW tests (administrator):** 5 of 5 passed.
- **YARA-X integration tests (real DLL):** 9 of 9 passed.
- **Foundry `verify`:** restore, build, test, format and audit all passed. No vulnerable packages.
- **Foundry `cycle --force`:** Verified. Inspection 15 of 15; last known good promoted.

## Remaining risks

- **YARA-X `include`.** Rule folders must stay administrator-only. Passing `YRX_DISABLE_INCLUDES` is a candidate for
  the next milestone.
- **Unsigned YARA-X DLL.** It is trusted by its pinned hash only. A LocalSystem service must load it only from an
  administrator-only folder, so the installed service does not load it yet.
- **Untested beyond fixtures.** Confidence values are uncalibrated, false-positive rates are measured on fixtures only,
  and no long fuzz campaign has been run. All three need the disposable VM.
