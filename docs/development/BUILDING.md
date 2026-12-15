# Building and verifying LUAV

Requires the .NET 10 SDK (pinned by `global.json`). Windows 11 x64.

| Task | Command |
|---|---|
| Verification cycle (build, tests, launch + health, perf, LKG) | `./tools/foundry.ps1 cycle` — see FOUNDRY.md |
| All quality gates (what CI runs) | `dotnet run -c Release --project tools/LUAV.Foundry -- verify` |
| Build only | `dotnet run -c Release --project tools/LUAV.Foundry -- build` |
| Build + test | `dotnet run -c Release --project tools/LUAV.Foundry -- test` |
| Format check | `dotnet run -c Release --project tools/LUAV.Foundry -- format` |
| Vulnerable package audit | `dotnet run -c Release --project tools/LUAV.Foundry -- audit` |
| Tests directly | `dotnet test --solution LUAV.slnx -c Release` |
| Apply formatting | `dotnet format LUAV.slnx` |

Each Foundry run writes a record to `.foundry/history/` (git-ignored) with each gate's status, exit code and
duration. Build/test success is recorded separately from application startup, runtime health and protection
capability. The `verify` gates do not launch anything; `cycle` does (see `FOUNDRY.md`).

## Running locally

| What | Command | Notes |
|---|---|---|
| Service (console, dev data dir) | `$env:DOTNET_ENVIRONMENT='Development'; dotnet run --project src/LUAV.Service` | Data and logs in `%LOCALAPPDATA%\LUAV-dev`. The process sensor needs an elevated terminal; otherwise it reports Unavailable. |
| Desktop shell | `dotnet run --project src/LUAV.Desktop` | No service connection yet (M3); shows honest not-implemented states. |
| ETW probe | `dotnet run -c Release --project tools/LUAV.Probe -- 15` | Elevated terminal required for real events. |

The service is not yet installed as a Windows service (M3).
