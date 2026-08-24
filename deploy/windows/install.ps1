# Install Sumud as a Windows scheduled task that runs 24/7.
#
# Windows has no built-in "run this program as a service" for arbitrary
# executables the way systemd does, so we register a Scheduled Task that starts
# at boot, runs with highest privileges (needed for packet capture), and is
# restarted automatically if it stops.
#
# Prerequisites:
#   1. Python 3.10+ installed and on PATH.
#   2. Npcap installed (https://npcap.com) - scapy needs it to capture on
#      Windows. Install it with "WinPcap API-compatible mode" enabled.
#
# Usage (run in an elevated PowerShell - "Run as Administrator"):
#   .\install.ps1 -Interface "Ethernet"
#
# Find your interface name with:  sumud interfaces

param(
    [string]$Interface = "",
    [int]$Port = 8000,
    [int]$RetentionDays = 30
)

$ErrorActionPreference = "Stop"
$TaskName = "Sumud"
$DataDir  = "$env:ProgramData\Sumud"

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
        Write-Error "Run this script in an elevated PowerShell (Run as Administrator)."
        exit 1
    }
}

Assert-Admin

Write-Host ">> Installing Sumud as a Windows scheduled task"

# 1. Install Sumud if the command is not available.
$sumud = Get-Command sumud -ErrorAction SilentlyContinue
if (-not $sumud) {
    Write-Host ">> Installing sumud via pip"
    python -m pip install --upgrade "sumud[live,web]"
    $sumud = Get-Command sumud -ErrorAction SilentlyContinue
    if (-not $sumud) {
        Write-Error "sumud not found on PATH after install. Ensure Python Scripts dir is on PATH."
        exit 1
    }
}
$SumudPath = $sumud.Source
Write-Host ">> sumud binary: $SumudPath"

# 2. Warn if Npcap is not detected.
if (-not (Test-Path "$env:SystemRoot\System32\Npcap")) {
    Write-Warning "Npcap does not appear to be installed. Live capture will fail without it."
    Write-Warning "Install it from https://npcap.com (enable WinPcap API-compatible mode)."
}

# 3. Create the data directory.
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# 4. Build the argument list.
$dbPath = Join-Path $DataDir "sumud.db"
$argList = @("service", "--host", "127.0.0.1", "--port", "$Port",
             "--db", "`"$dbPath`"", "--retention-days", "$RetentionDays")
if ($Interface -ne "") {
    $argList += @("--interface", "`"$Interface`"")
}
$arguments = $argList -join " "

# 5. Define the scheduled task: run at startup, highest privileges, auto-restart.
$action = New-ScheduledTaskAction -Execute $SumudPath -Argument $arguments -WorkingDirectory $DataDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0)

# 6. Register (replacing any existing task of the same name).
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings `
    -Description "Sumud Network Intrusion Detection (24/7)" | Out-Null

# 7. Start it now.
Start-ScheduledTask -TaskName $TaskName

Write-Host ""
Write-Host ">> Done. Sumud is registered and running."
Write-Host "   Status:  Get-ScheduledTask -TaskName $TaskName"
Write-Host "   Stop:    Stop-ScheduledTask -TaskName $TaskName"
Write-Host "   Remove:  Unregister-ScheduledTask -TaskName $TaskName"
Write-Host "   Dashboard: http://127.0.0.1:$Port/"
