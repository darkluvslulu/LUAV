# Contributing to LUAV

Thank you for your interest. Please read this before opening a pull request.

## Contributor License Agreement (required)

LUAV is offered under the AGPL-3.0-only **and** under a separate commercial licence. To keep that possible,
the project must be able to license every contribution under both. So:

- **Every contributor must agree to the LUAV Contributor License Agreement (CLA) before their first pull
  request is merged.** You keep the copyright in your contribution; the CLA grants the project the right to
  distribute it under the AGPL and under other licences, including commercial ones.
- Pull requests are not merged until the CLA has been agreed. A CLA check will run on each pull request.
- If you cannot agree to the CLA, please open an issue describing the change instead of sending code.

> Status: the CLA text and the automated CLA check are not set up yet. Until they are, external pull requests
> will not be merged.

## Engineering rules

All changes follow the project's engineering requirements (see `CLAUDE.md` and `docs/`):

- No simulated or fake security functionality; capabilities are reported honestly.
- Build with zero warnings, all tests passing, formatting clean:
  `dotnet run --project tools/LUAV.Foundry -- verify`.
- Significant technical decisions are recorded as ADRs in `docs/decisions/`.
- Never include real malware. Use harmless fixtures and EICAR only.

## Reporting security issues

Please do not open a public issue for a vulnerability in LUAV. Use GitHub's private vulnerability reporting
on this repository instead.
