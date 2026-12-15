# ADR-0016: Standard ETW process telemetry (M4)

- Status: Accepted
- Date: 2026-12-15
- Amends: ADR-0002 (ETW process sensor), ADR-0007 (sensor abstraction)

## Context

M4 requires real, normalised process start/stop telemetry with PID-reuse-safe identity, honest health and
measured cost, using only standard user-mode Windows capabilities (ADR-0004).

Facts established by live, elevated runs on this machine (Windows 11 Home 10.0.26300, 2026-12-15):

- `Microsoft-Windows-Kernel-Process` (GUID `22fb2cd6-…-0e716`, keyword `0x10`) delivers ProcessStart
  **v4** and ProcessStop **v2** to an administrator real-time session. Observed start payload fields:
  ProcessID, ProcessSequenceNumber, CreateTime, ParentProcessID, ParentProcessSequenceNumber, SessionID,
  Flags, ProcessTokenElevationType, ProcessTokenIsElevated; stop: ProcessID, ProcessSequenceNumber,
  CreateTime, ExitTime, ExitCode, …, ImageName.
- **TraceEvent 4.0.2 does not decode ProcessStart ImageName** (v3/v4 template field 11): decoding stops at
  the variable-length `MandatoryLabel` SID. Confirmed with the probe's `--dump-payload`.
- `TraceEventSession.EventsLost` throws `COMException 0x80071069` once the session has stopped.
- ETW real-time delivery without flushing had ~1.9 s mean / ~3 s max latency at idle; most short-lived
  processes had already exited when LUAV saw their start event.
- The kernel `ProcessSequenceNumber` is unique per boot and was present on every observed event; 33–43 PIDs
  were reused within a single 200-process stress run.

## Decision

1. **Process identity** = (PID, start time, kernel sequence number). Two identities are the same instance only
   if both sequence numbers match, or (when either is missing) both start times match. A PID alone never
   identifies a process. Lineage links child→parent only when the parent is not provably a different
   instance and started first.
2. **Pipeline**: the ETW callback only offers a raw record to a bounded channel (default 8,192; drop-newest,
   counted, never blocks ETW). A consumer normalises, enriches, validates and yields. Dropped and rejected
   events leave visible sequence gaps.
3. **ImageName for starts** is decoded from the raw payload (`KernelProcessPayload`) only when the payload
   matches the documented layout (first field equals the decoded PID, revision-1 SID with ≤15
   sub-authorities, NUL-terminated UTF-16). Anything else yields no image name, not a guess.
4. **Enrichment** (command line, user SID, full image path) is read from the live process only after
   verifying its creation time matches the event (±1 ms). Outcomes are explicit on every event: Complete,
   Partial, ProcessExited, IdentityMismatch, AccessDenied, NotAttempted. Mismatched or exited processes get
   nothing attached. Command-line capture can be disabled (`Luav:CaptureCommandLine`).
5. **Session flush every 50 ms** (configurable). Measured: idle CPU 0.056 % vs 0.060 % without flushing;
   mean delivery latency 96 ms vs 1,930 ms; complete enrichment on a 200-process burst 325 vs 3 of 405 starts.
6. **Health states**: Starting, Healthy, Degraded, Unavailable, Failed, Stopped (+Unknown). Quiet ≠ failed:
   a running session with no events is Healthy with a note. Degraded = recovery, provider-reported loss or
   queue drops within 5 min, or a failed visibility self-test. Unavailable/Failed/Stopped are terminal for
   that run.
7. **Visibility self-test**: after start, launch `cmd.exe /d /c "exit 0"` and require its start event within
   10 s; unconfirmed → Degraded with a reason.
8. **Recovery**: unexpected session end or exception → restart with exponential backoff (1 s → 30 s); more
   than 5 attempts within 10 min → Failed. Access denied → Unavailable (no retry).
9. **Restricted capabilities** (ETW-TI, AM-PPL, ELAM, WESP) are reported as explicit `Unavailable`
   descriptors with eligibility, missing prerequisites and limitations; AM-PPL status uses the real
   `GetProcessInformation(ProcessProtectionLevelInfo)` result. None are simulated.

## Alternatives considered

- **Security Event Log 4688**: needs "Audit Process Creation" (and a separate policy for command lines),
  which is off by default. LUAV will not change the machine's audit policy, and the event lacks the kernel
  sequence number. Rejected as a primary source; may be read opportunistically later if the owner enables it.
- **NT Kernel Logger / `KernelTraceEventParser`**: single system-wide session shared with other tools;
  conflicts are likely. Rejected.
- **WMI `Win32_ProcessStartTrace`**: polling-based, higher latency, no sequence number. Rejected.
- **Fix TraceEvent upstream**: worth reporting, but LUAV cannot wait on it; the bounded raw decode is used
  until a fixed version is verified.

## Consequences / limitations

- Requires administrator; without it the sensor is **Unavailable**, never simulated.
- Enrichment is best-effort: very short-lived processes still exit before inspection (80 of 405 starts in the
  50 ms burst run). Their events are still delivered with `ProcessExited`.
- Command lines are read from user-mode process memory; a process can modify its own PEB, so the command line
  is evidence, not proof. Protected processes return AccessDenied/Partial.
- An administrator (or malware running as one) can stop the ETW session; LUAV detects the stop and reports
  Degraded/Failed but cannot prevent it without restricted capabilities (ADR-0004).
- The raw ImageName decode depends on the current payload layout; the PID guard and tests catch layout
  changes but a different, PID-preserving layout change would need a new test case.
- Stress tested to ~300 process starts/s; the point where ETW loss or queue drops begin is not yet measured.
