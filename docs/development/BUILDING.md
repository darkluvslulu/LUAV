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

## Installing the development service

The desktop app shows live health only from the installed service (it verifies the service's identity with
the Service Control Manager before sending anything). Install from an **elevated** PowerShell:

```powershell
dotnet publish src/LUAV.Service -c Release -o artifacts/service
.\tools\service.ps1 install -Source artifacts\service   # registers "LUAV", manual start, LocalSystem
.\tools\service.ps1 start
.\tools\service.ps1 status                              # no elevation needed
```

Re-running `install` updates the binaries in place. `.\tools\service.ps1 uninstall` removes the service and
`%ProgramFiles%\LUAV\Service`; add `-RemoveData` to also delete `%ProgramData%\LUAV` (database, audit log,
logs). To talk to a console `LUAV.Service` instead (development only, shown as unverified), start the desktop
with `--allow-development-service`.

After changing a package version: `dotnet restore LUAV.slnx --force-evaluate` to update the lock files
(CI and `LUAV.Foundry verify` restore in locked mode).
