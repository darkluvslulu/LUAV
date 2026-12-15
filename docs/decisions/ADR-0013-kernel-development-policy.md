# ADR-0013: Kernel development policy

- Status: Accepted
- Date: 2026-12-15

## Context
Kernel callbacks (process/thread/image/object, minifilters) would close major visibility gaps (threat
model §4–8), but production drivers require EV certificate, Microsoft attestation/WHCP signing, HVCI
compatibility, and carry crash/BSOD and security risk (risk register R9).

## Decision
- LUAV ships **no kernel driver**. The product must stand on user-mode telemetry (ADR-0004).
- Kernel research, if pursued, lives in a separate repository/folder (`research/kernel`), builds only for
  test-signing VMs, is never referenced by product code, never installed on the dev host, and requires
  an ADR stating the visibility gap it addresses and the measured benefit.
- LUAV never asks users to disable Secure Boot, VBS, HVCI, or driver signature enforcement.

## Revisit when
LUAV has an EV certificate, a Partner Center account, a documented gap that user-mode cannot close, and
a crash-safety test plan.
