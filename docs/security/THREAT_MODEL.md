# LUAV Threat Model: Attack Techniques

- Status: Accepted (M1), 2026-12-15. Complements [INITIAL_THREAT_MODEL.md](INITIAL_THREAT_MODEL.md),
  which covers STRIDE threats against LUAV's own components (IPC, storage, updates).
- Scope: threats to the **protected endpoint** and to **LUAV's visibility**. LUAV's realistic capability is
  user-mode, administrator-level telemetry without ELAM, PPL, ETW-TI or a kernel driver (ADR-0004, ADR-0013).
- **No entry here is a promise of detection.** "Strategy" is what LUAV intends to try; "Limitations" is
  what it will miss. Telemetry marked *(planned)* has no provider yet; only Kernel-Process exists today.
- Testing rule: only harmless fixtures, EICAR, self-written benign simulators, and public open-source
  test frameworks run in **disposable VMs**. No live malware on the development host or in CI.

## Telemetry key

| Code | Source | Status |
|---|---|---|
| KP | ETW Microsoft-Windows-Kernel-Process (process start/stop; image load keyword available) | process: Exists; image load: planned |
| KF | ETW Microsoft-Windows-Kernel-File | planned |
| KR | ETW Microsoft-Windows-Kernel-Registry | planned |
| KN | ETW Microsoft-Windows-Kernel-Network / TCPIP, DNS-Client | planned |
| PS | ETW Microsoft-Windows-PowerShell (script block logging 4104) + AMSI provider events | planned |
| EL | Event Log: Security (4688, 4624, 4672, 4697, 4698, 1102), System (7045, 7036), CodeIntegrity, TaskScheduler, WMI-Activity, Defender | planned |
| FS | On-demand file inspection (hash, PE, signature, YARA-X) | planned |
| MEM | User-mode memory inspection of processes (ReadProcessMemory as SYSTEM) | planned, research |
| TI | ETW Threat-Intelligence | **Unavailable** (requires AM-PPL) |

---

### 1. Malicious executables
- **Assets:** user data, credentials, system integrity.
- **Attack surface:** downloads, email attachments, removable media, lateral copy.
- **Telemetry:** KP (start, lineage), KF (file create), FS, EL (Mark-of-the-Web via Zone.Identifier stream read in FS).
- **Strategy:** hash/signature/reputation on create and first execution; YARA-X; PE anomalies (packer,
  entropy per section, missing signature from writable user locations); lineage (browser → exe in
  Downloads → child script host).
- **Limitations:** detection after process start (no kernel pre-execution block without a minifilter);
  novel unsigned binaries with clean structure will often be "unknown", not "malicious".
- **Testing:** EICAR, benign test PEs with crafted anomalies, packed hello-world, clean-software corpus for FPs.

### 2. Script-based attacks (PowerShell, WSH, mshta, cmd, Python)
- **Assets:** as above; frequent first stage.
- **Attack surface:** Office macros, LNK, HTA, ISO/ZIP containers, scheduled scripts.
- **Telemetry:** KP command lines (from EL 4688 with command-line auditing, or ETW where present), PS 4104
  script blocks, AMSI events, KF (script file drop).
- **Strategy:** lineage rules (Office/browser/PDF reader → script host), obfuscation features
  (encoded commands, heavy concatenation), download cradles, AMSI result correlation.
- **Limitations:** script block logging must be enabled (policy); LUAV cannot register as an AMSI provider
  scanning content in a way that blocks without being loaded in-process — AMSI provider registration is
  feasible but its security implications need an ADR; obfuscation evades static patterns.
- **Testing:** benign scripts reproducing patterns (encoded `Write-Output`), Atomic Red Team-style tests in VM.

### 3. Webshell activity
- **Assets:** web server host, hosted data.
- **Attack surface:** IIS/Apache/Tomcat writable web roots.
- **Telemetry:** KP (w3wp.exe/httpd/java spawning cmd/powershell), KF (new .aspx/.php/.jsp in web roots).
- **Strategy:** server-process → shell child is a high-signal lineage rule; new script files in web roots
  by unexpected writers.
- **Limitations:** in-process webshells (no child process, e.g. .NET in-memory) are largely invisible
  without TI/memory telemetry. Relevant only where LUAV runs on servers.
- **Testing:** local IIS in VM with a benign "shell" page that spawns `whoami`.

### 4. Credential access
- **Assets:** LSASS secrets, SAM/SECURITY hives, browser credential stores, DPAPI keys.
- **Attack surface:** LSASS handle/dump, `reg save`, shadow-copy access, browser profile reads.
- **Telemetry:** KP (procdump/rundll32 comsvcs patterns), KR/EL (`reg save HKLM\SAM`), KF (reads of browser
  Login Data by non-browser processes), EL 4656/4663 if object auditing enabled.
- **Strategy:** command-line and lineage rules; file-access rules on credential stores by unexpected images.
- **Limitations:** **LSASS handle-open telemetry needs kernel ObRegisterCallbacks or ETW-TI — not available.**
  Direct syscalls/in-memory dumping largely invisible. Credential Guard (VBS) is the real mitigation; LUAV
  reports its status but does not replace it.
- **Testing:** benign simulation (reg save in VM, comsvcs MiniDump of a dummy process, not LSASS).

### 5. Process tampering (injection, hollowing, APC, unhooking)
- **Assets:** trusted process identities, security tools.
- **Attack surface:** OpenProcess + WriteProcessMemory/CreateRemoteThread, section mapping, thread context changes.
- **Telemetry:** KP thread start (remote thread: creator PID ≠ owner PID) *(planned via Kernel-Process thread keyword)*, MEM (private executable regions, image/memory mismatch).
- **Strategy:** remote-thread creation into sensitive processes; periodic/triggered memory scans for
  unbacked executable memory in suspicious lineage.
- **Limitations:** most precise signals (VirtualAlloc/WriteVirtualMemory remote, SetThreadContext) are
  **ETW-TI only**. Memory scanning is expensive and racy; it will miss short-lived injection.
- **Testing:** self-written injector into a dummy target process in VM.

### 6. Process ghosting
- **Mechanism:** file is put in delete-pending state, an image section is created from it, the file is
  closed (deleted), then a process is created from the section — no file backs the process.
- **Telemetry:** KF (create + set-disposition delete by the creator shortly before process start), KP
  (start event with image path that no longer exists / cannot be opened), MEM (image with no file).
- **Strategy:** on process start, verify the image file exists and its hash can be taken; correlate with
  delete-pending activity by the parent.
- **Limitations:** race-dependent; without a kernel callback LUAV sees the process after creation, never
  blocks it. Path in KP may still show the original name.
- **Testing:** open-source PoC compiled in VM against a benign payload (e.g. calc-like test binary).

### 7. Process doppelgänging
- **Mechanism:** NTFS transaction (TxF): payload written within a transaction, section created, transaction
  rolled back; the process runs code never committed to disk.
- **Telemetry:** KF (transacted file operations, if exposed by provider), MEM (in-memory image ≠ on-disk file).
- **Strategy:** compare on-disk hash with in-memory image header/sections for new processes in suspicious
  lineage; flag TxF use by non-installer processes.
- **Limitations:** TxF visibility via standard ETW is uncertain (**verify**). Memory/disk comparison is
  partial and costly.
- **Testing:** PoC in VM with benign payload; measure whether any LUAV signal fires; document result honestly.

### 8. Process herpaderping
- **Mechanism:** payload written, section created, file content overwritten/obscured before the process's
  initial thread starts, so on-access scanners see benign content.
- **Telemetry:** KF (writes to a file by the same process that just created a process from it), KP, MEM.
- **Strategy:** rule: write to an image file of a process created < N ms earlier by the writer; memory vs
  disk mismatch.
- **Limitations:** same as ghosting: post-creation detection only.
- **Testing:** public PoC in VM with benign payload.

### 9. Ransomware
- **Assets:** user and network-share data, backups.
- **Telemetry:** KF (write/rename/delete rates, extension changes), FS (format validation, entropy deltas),
  canary files, KP lineage + reputation, EL (shadow-copy deletion, see 10).
- **Strategy:** multi-signal score (ADR-0008 pipeline), canary modification is high-fidelity; graduated
  response (suspend → terminate) gated by policy; intermittent encryption handled by format validation,
  not entropy alone.
- **Limitations:** post-write detection: some files will be encrypted before response; remote encryption
  from another host over SMB is seen only as the System/SMB process writing. Legitimate mass writers
  (backup, sync, build tools, games patching) must be measured as FPs.
- **Testing:** self-written benign "encryptor" (XOR on test-corpus copies) in VM; FP corpus: compiler builds,
  7-Zip archive creation, OneDrive sync, photo exports.

### 10. Recovery interference
- **Assets:** shadow copies, backups, WinRE, boot configuration.
- **Telemetry:** KP command lines (`vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete`,
  `bcdedit /set recoveryenabled no`, `reagentc /disable`), EL (VSS events, 524 backup catalog deletion).
- **Strategy:** high-severity rules; strong contributor to ransomware score.
- **Limitations:** API-level deletion (COM/IOCTL) without those tools has no command line.
- **Testing:** run the commands against a VM snapshot.

### 11. EDR / security-product interference
- **Assets:** LUAV itself, Defender, Firewall, event logging.
- **Telemetry:** LUAV self-health (sensor Stale/Faulted, ETW session stopped), EL (1102 log cleared, 7036
  service stops, Defender 5001/5007 config changes), KR (Defender/firewall policy keys), KP (`sc stop`,
  `logman stop`, `wevtutil cl`).
- **Strategy:** treat visibility loss as a security event; detect tampering with Defender settings
  (LUAV never disables Defender itself).
- **Limitations:** **Admin-level attacker can terminate LUAV (no PPL).** Detection may come only from the
  watchdog's last breath or from the gap on restart.
- **Testing:** stop ETW session / kill service in VM; assert alert or recorded gap.

### 12. Vulnerable drivers (BYOVD)
- **Assets:** kernel integrity, security tools.
- **Telemetry:** EL System 7045 / Security 4697 (service install), CodeIntegrity operational log, KP image
  load of `.sys` *(planned)*, FS hash of driver files.
- **Strategy:** match driver hashes against Microsoft's vulnerable driver blocklist and public lists
  (e.g. loldrivers); report whether HVCI/blocklist is enabled.
- **Limitations:** LUAV cannot prevent a driver load and is blind once kernel code runs.
- **Testing:** install a known-benign signed test driver in a test-signing VM; hash-match logic unit-tested.

### 13. Supply-chain compromise
- **Assets:** endpoint via trusted software updates; LUAV's own build chain.
- **Telemetry:** KP lineage from updaters, FS signature changes across versions, KN unusual destinations.
- **Strategy (endpoint):** flag signer changes for known software, unsigned children of signed updaters.
  **(LUAV itself):** pinned deps, lock files, NuGet audit, SHA-pinned Actions, signed releases (risk R15–R20).
- **Limitations:** a correctly signed malicious update is generally indistinguishable at the endpoint.
- **Testing:** unit tests on signer-change logic with fixture metadata.

### 14. Signed-binary abuse (LOLBins)
- **Assets:** allow-listing assumptions.
- **Telemetry:** KP command lines + lineage, KN (certutil/bitsadmin network), KF.
- **Strategy:** per-LOLBin rules with argument patterns (`certutil -urlcache`, `rundll32` with URL/js,
  `regsvr32 /i:http`, `mshta http`), weighted by lineage.
- **Limitations:** high FP potential; admin tooling uses the same binaries. Rules need an FP corpus.
- **Testing:** benign invocations in VM; FP replay of normal admin scripts.

### 15. OAuth and automation abuse
- **Assets:** cloud identities, tokens cached on the endpoint.
- **Telemetry (endpoint only):** KF reads of token caches (browser cookies, `%LOCALAPPDATA%\.IdentityService`,
  CLI token files) by unexpected processes; KP use of cloud CLIs from unusual lineage; KN to OAuth endpoints
  from non-browser processes.
- **Strategy:** token-cache access by non-owner processes.
- **Limitations:** consent phishing and server-side token abuse happen in the cloud — **out of endpoint
  visibility**. LUAV must not claim cloud identity protection.
- **Testing:** benign script reading a dummy token file in VM.

### 16. Sensor interference
- **Assets:** LUAV visibility.
- **Attack surface:** stopping ETW sessions, disabling providers, patching ntdll `EtwEventWrite` in user
  processes, flooding.
- **Telemetry:** health monitor (Stale/Faulted) [Exists], `LostEvents`, `DroppedEvents`, sequence gaps
  [Exists], session existence watchdog *(planned)*.
- **Strategy:** treat as an alert, auto-restart session, record the gap window.
- **Limitations:** in-process ETW patching affects user-mode providers (PowerShell, .NET) of that process —
  kernel providers are unaffected. Silence alone is ambiguous on idle systems (staleAfter tuning).
- **Testing:** `logman stop LUAV-KernelProcess -ets` in VM → assert Faulted/Stale within threshold;
  flood test → assert drops counted.

### 17. Telemetry loss (non-malicious)
- **Assets:** detection completeness.
- **Causes:** ETW buffer overrun under load, LUAV backlog, service restart, sleep/hibernate.
- **Telemetry/strategy:** same three loss signals; ReceivedAt−Timestamp backlog metric; recorded downtime
  windows on restart.
- **Limitations:** lost events are unrecoverable; detection during gaps is degraded and must be shown as such.
- **Testing:** BenchmarkDotNet/stress harness producing high process-start rates in VM (M2).

### 18. Privilege escalation
- **Assets:** SYSTEM/admin context — including via LUAV's own service.
- **Telemetry:** KP (integrity level/user change in lineage: medium parent → SYSTEM child), EL 4672/4688
  token elevation type, service/task creation (7045, 4698).
- **Strategy:** lineage rules for unexpected SYSTEM children of user processes; new services/tasks pointing
  at user-writable paths. For LUAV's own surface: INITIAL_THREAT_MODEL T1–T13.
- **Limitations:** kernel exploits leave little user-mode trace; token manipulation needs TI-level telemetry.
- **Testing:** benign service-creation pointing at user-writable path in VM; IPC fuzzing of LUAV service (M3).

---

## Coverage summary (honest)

| Area | Expected coverage with available telemetry |
|---|---|
| Process-lineage-based attacks (scripts, LOLBins, webshell children, recovery interference) | Good, once command lines and more providers land |
| File-based (executables, ransomware, ghosting/herpaderping indicators) | Moderate; post-execution only |
| In-memory (injection, doppelgänging, credential dumping from LSASS) | **Weak** without ETW-TI / kernel callbacks |
| Kernel (BYOVD after load) | **None** beyond load-time indicators |
| Cloud/OAuth | **Out of scope** beyond local token-cache access |
| Own visibility loss | Good (exists for process sensor) |
