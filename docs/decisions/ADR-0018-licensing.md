# ADR-0018: Licensing — AGPL-3.0-only with commercial dual licence

- Status: Accepted
- Date: 2026-12-15

## Context

The repository was public with no licence (all rights reserved by default), so nobody could legally use or
contribute to it. The owner wants LUAV genuinely open source while keeping the option to sell it and to stop
closed-source rebranding or hosted resale.

## Decision

- Code is licensed **AGPL-3.0-only** (official text from gnu.org in `LICENSE`; SPDX in `Directory.Build.props`).
  The network clause (section 13) also covers future hosted components (e.g. a management console).
- The copyright holder offers a **separate commercial licence** (dual licensing), stated in the README.
- **"-only", not "-or-later"**: the project, not a future licence version, decides the terms; relicensing
  stays with the copyright holder, which dual licensing requires.
- **CLA before the first external contribution** (CONTRIBUTING.md), so every line can be dual-licensed.
  No external PR is merged until the CLA text and an automated check exist.
- **Name and logo** are reserved separately (TRADEMARK.md): forks are allowed but must rebrand.

## Dependency compatibility (checked 2026-12-15)

All direct dependencies are MIT (Microsoft packages, TraceEvent, Avalonia, CommunityToolkit.Mvvm,
BenchmarkDotNet) or Apache-2.0 (Serilog, xunit); Apache-2.0 is compatible with (A)GPLv3. Transitive SQLite
components are MIT/Apache-2.0/public domain. A licence check is required before adding any dependency.

## Alternatives considered

- **MIT / Apache-2.0**: maximum adoption, but allows closed-source rebranding and resale. Rejected.
- **GPLv3**: protects distributed binaries but not hosted modifications. Rejected.
- **Source-available (BSL, SSPL)**: not open source; conflicts with the project's stated openness. Rejected.

## Consequences / limitations

- Companies with blanket AGPL bans need the commercial licence (intended).
- The AGPL obliges anyone distributing LUAV binaries, including the project, to provide corresponding source.
- This is an engineering record, not legal advice; the CLA text, the commercial licence terms and any
  trademark registration need review by a lawyer.
