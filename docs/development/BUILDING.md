| Static inspection fixtures | `dotnet run -c Release --project tools/LUAV.Probe -- inspect-fixtures --yara-lib third_party/yara-x/yara_x_capi.dll --yara-rules rules/yara` | Harmless fixtures through the real engine; no elevation needed. Without `--yara-lib`, YARA-X fixtures are reported not verified. |

## YARA-X native library (optional, not committed)

LUAV uses the official YARA-X C API (ADR-0020). Install it once per machine; CI runs without it and reports YARA-X
as not verified.

1. Download `yara-x-capi-v1.25.0-x86_64-pc-windows-msvc.zip` (21,177,003 bytes) from
   <https://github.com/VirusTotal/yara-x/releases/tag/v1.25.0>.
2. Verify: `(Get-FileHash .\yara-x-capi-v1.25.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash` must equal
   `62A4072FFEA85875F3DF15A7C7DCA1A115B4BC4DB0FD54896E11BD8EFA6881C1`. Do not use it if it differs.
3. Extract only `yara_x_capi.dll` to `third_party\yara-x\` (git-ignored). Expected DLL SHA-256:
   `0AF2B63697279E8CC49CD79541D8FB2709AFFCB07304F6097021D5392BDBF6B3`. The DLL is not Authenticode-signed upstream.
4. Service: set `Luav:Inspection:YaraLibraryPath` and `Luav:Inspection:YaraRulesDirectory` (reviewed `.yar` files
   only). Unset, the `static-inspection` health component reports YARA-X as not available.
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
