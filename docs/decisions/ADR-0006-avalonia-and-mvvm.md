# ADR-0006: Avalonia UI with MVVM

- Status: Accepted (subject to M5 compatibility spike)
- Date: 2026-12-15

## Context
The desktop UI needs a modern, custom-styled (matte black, frosted glass, lavender #C8A9F4) look and
must stay unprivileged.

## Decision
- Avalonia 12.x (latest stable observed on NuGet: 12.2.1), MVVM. ViewModels depend only on
  `LUAV.Contracts` through an `IProtectionClient` interface (IPC client), so ViewModels are unit-testable
  with a fake client.
- MVVM helper library: CommunityToolkit.Mvvm candidate — verify licence/health before adoption.
- Every bound value originates from service state; when the service is unreachable the UI shows
  "Service unavailable" rather than cached "Protected".
- A capability that is Unavailable/Degraded is rendered as such with its reason.

## Alternatives
WinUI 3 (native look, Windows-only, heavier packaging); WPF (mature, dated styling, no acrylic without
interop). Avalonia gives full styling control and good performance.

## Consequences / verification needed
- Spike in M5: net10.0 compatibility, acrylic/blur on Windows 11, memory footprint, accessibility
  (screen reader support), high-DPI.
