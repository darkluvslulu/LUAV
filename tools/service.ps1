#Requires -Version 5.1
<#
.SYNOPSIS
  Installs, updates, starts, stops, inspects or removes the LUAV development service.

.DESCRIPTION
  install    Copies a published build into %ProgramFiles%\LUAV\Service (admin-write only), restricts
             %ProgramData%\LUAV to SYSTEM and Administrators, registers the "LUAV" service as LocalSystem with
             MANUAL start, a hardened service DACL and restart-on-failure. If the service exists, its binaries
             are replaced (stop, copy, start-type unchanged).
  uninstall  Stops and deletes the service and removes the install directory. The data directory (database,
             audit log, logs) is kept unless -RemoveData is given.
  start/stop Controls the service.
  status     Shows registration, state, binary path, service DACL and data-directory ACL.

  install/uninstall/start/stop need an elevated PowerShell. Nothing here disables or changes any Windows
  security feature.

.EXAMPLE
  dotnet publish src/LUAV.Service -c Release -o artifacts/service
  .\tools\service.ps1 install -Source artifacts\service      # elevated
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('install', 'uninstall', 'start', 'stop', 'status')]
    [string]$Action,

    # Folder containing a published LUAV.Service build (required for install).
    [string]$Source,

    # With uninstall: also delete %ProgramData%\LUAV (database, audit log, logs).
    [switch]$RemoveData
)

$ErrorActionPreference = 'Stop'
$Name = 'LUAV'
$InstallDir = Join-Path $env:ProgramFiles 'LUAV\Service'
$DataDir = Join-Path $env:ProgramData 'LUAV'
$Exe = Join-Path $InstallDir 'LUAV.Service.exe'

# Service DACL (SDDL): SYSTEM and Administrators may control and configure; interactive and service logons may
# only query configuration/status and interrogate (no start/stop, no user-defined control codes).
$ServiceSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)'

function Assert-Elevated {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "'$Action' needs an elevated (administrator) PowerShell."
    }
}

function Invoke-Sc([string[]]$ScArgs) {
    $out = & sc.exe @ScArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw "sc.exe $($ScArgs -join ' ') failed ($LASTEXITCODE): $out" }
    $out
}

function Wait-State([string]$State, [int]$Seconds = 30) {
    $svc = Get-Service -Name $Name
    $svc.WaitForStatus($State, [TimeSpan]::FromSeconds($Seconds))
}

function Protect-DataDirectory {
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    # Protected DACL on the top folder only: SYSTEM and Administrators (ProgramData would otherwise let Users
    # create files here). Never apply /inheritance:r recursively: on files it leaves an empty DACL.
    & icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls (grant) failed on $DataDir ($LASTEXITCODE)." }
    & icacls.exe $DataDir /setowner '*S-1-5-32-544' /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls (owner) failed on $DataDir ($LASTEXITCODE)." }
    # Everything below inherits exactly that (also repairs files whose ACL was changed).
    if (Get-ChildItem -LiteralPath $DataDir -Force | Select-Object -First 1) {
        & icacls.exe (Join-Path $DataDir '*') /reset /T /C /Q | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls (reset children) failed under $DataDir ($LASTEXITCODE)." }
    }
}

switch ($Action) {
    'install' {
        Assert-Elevated
        if (-not $Source) { throw 'install needs -Source <published LUAV.Service folder>.' }
        $Source = (Resolve-Path $Source).Path
        if (-not (Test-Path (Join-Path $Source 'LUAV.Service.exe'))) { throw "No LUAV.Service.exe in $Source." }

        $existing = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($existing -and $existing.Status -ne 'Stopped') {
            Stop-Service -Name $Name
            Wait-State 'Stopped'
        }

        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        # Mirror the published build; /PURGE removes files that are no longer part of it.
        & robocopy.exe $Source $InstallDir /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "Copying the build failed (robocopy $LASTEXITCODE)." }
        Protect-DataDirectory

        if (-not $existing) {
            # New-Service passes the path straight to CreateService, so the quotes survive (no unquoted path).
            New-Service -Name $Name -BinaryPathName ('"{0}"' -f $Exe) -DisplayName 'LUAV Endpoint Security (development build)' `
                -Description 'LUAV development build. Observes process activity; does not block threats.' -StartupType Manual | Out-Null
            Invoke-Sc @('failure', $Name, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000//0') | Out-Null
            Invoke-Sc @('sdset', $Name, $ServiceSddl) | Out-Null
            Write-Output "Installed service '$Name' (manual start) -> $Exe"
        }
        else {
            Write-Output "Updated binaries of existing service '$Name' -> $InstallDir"
        }
    }

    'uninstall' {
        Assert-Elevated
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($svc) {
            if ($svc.Status -ne 'Stopped') { Stop-Service -Name $Name; Wait-State 'Stopped' }
            Invoke-Sc @('delete', $Name) | Out-Null
            Write-Output "Deleted service '$Name'."
        }
        else {
            Write-Output "Service '$Name' is not installed."
        }

        if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir; Write-Output "Removed $InstallDir." }
        if ($RemoveData -and (Test-Path $DataDir)) { Remove-Item -Recurse -Force $DataDir; Write-Output "Removed $DataDir." }
        elseif (Test-Path $DataDir) { Write-Output "Kept $DataDir (use -RemoveData to delete the database, audit log and logs)." }
    }

    'start' { Assert-Elevated; Start-Service -Name $Name; Wait-State 'Running'; Write-Output "Service '$Name' is running." }
    'stop' { Assert-Elevated; Stop-Service -Name $Name; Wait-State 'Stopped'; Write-Output "Service '$Name' is stopped." }

    'status' {
        $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
        if (-not $svc) { Write-Output "Service '$Name' is not installed."; return }
        [pscustomobject]@{
            Name      = $svc.Name
            State     = $svc.State
            StartMode = $svc.StartMode
            Account   = $svc.StartName
            ProcessId = $svc.ProcessId
            PathName  = $svc.PathName
        } | Format-List | Out-String | Write-Output
        Write-Output ('Service DACL: ' + ((& sc.exe sdshow $Name) -join '').Trim())
        if (Test-Path $DataDir) { Write-Output "Data directory ACL:"; & icacls.exe $DataDir }
    }
}
