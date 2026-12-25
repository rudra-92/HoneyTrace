<#
.SYNOPSIS
    Stops only the application processes launched by start-honeytrace-demo.ps1.
.DESCRIPTION
    Terminates recorded PIDs and their child process trees. Leaves PostgreSQL
    and all unrelated processes untouched.
#>
$ErrorActionPreference = "Stop"

$HoneyTraceRoot = Split-Path -Parent $PSScriptRoot
$LogDir = Join-Path $HoneyTraceRoot "logs\demo"
$PidFile = Join-Path $LogDir "pids.json"

Write-Host "=== HoneyTrace Demo Shutdown ===" -ForegroundColor Yellow

if (-not (Test-Path $PidFile)) {
    Write-Host "[INFO] No launcher PID file found at $PidFile. Nothing to stop." -ForegroundColor Gray
    exit 0
}

$entries = @()
try {
    $raw = Get-Content $PidFile -Raw | ConvertFrom-Json
    $entries = @($raw)
} catch {
    Write-Host "[WARN] Could not parse PID file; removing stale file." -ForegroundColor Yellow
    Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
    exit 0
}

foreach ($entry in $entries) {
    $procId = $entry.pid
    $name = $entry.name
    if (-not $procId) { continue }
    $existing = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if ($existing) {
        & taskkill /T /F /PID $procId | Out-Null
        Write-Host ("[STOPPED] {0} (PID {1})" -f $name, $procId) -ForegroundColor Cyan
    } else {
        Write-Host ("[ALREADY STOPPED] {0} (PID {1})" -f $name, $procId) -ForegroundColor Gray
    }
}

Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
Write-Host "[OK] Demo processes stopped. PostgreSQL and database records were preserved." -ForegroundColor Green
