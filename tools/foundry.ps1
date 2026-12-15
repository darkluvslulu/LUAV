# Runs LUAV Foundry from a copy outside its own build output, so a cycle can rebuild tools/LUAV.Foundry.
# Usage: ./tools/foundry.ps1 cycle [options]
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root '.foundry/tool'
dotnet publish (Join-Path $root 'tools/LUAV.Foundry/LUAV.Foundry.csproj') -c Release -o $out --nologo -v quiet
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Push-Location $root
try { & (Join-Path $out 'LUAV.Foundry.exe') @args; exit $LASTEXITCODE } finally { Pop-Location }
