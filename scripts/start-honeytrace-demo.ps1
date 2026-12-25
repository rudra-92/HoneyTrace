<#
.SYNOPSIS
    One-click startup launcher for the HoneyTrace Hackathon Demo ecosystem.
.DESCRIPTION
    Checks PostgreSQL, starts all 6 application processes in dependency order with
    separate logs, passes matching sensor heartbeat tokens without printing secrets,
    verifies health checks and 3/3 sensor heartbeats, and opens Demo Mode.
.PARAMETER NoBrowser
    Do not automatically open the browser after startup.
#>
param(
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"

$HoneyTraceRoot = Split-Path -Parent $PSScriptRoot
$TestingRoot = Join-Path $HoneyTraceRoot "decoys"
$LogDir = Join-Path $HoneyTraceRoot "logs\demo"
$PidFile = Join-Path $LogDir "pids.json"
$BackendEnvPath = Join-Path $HoneyTraceRoot "backend\.env"

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

function Test-PortOpen {
    param([string]$HostName = "127.0.0.1", [int]$Port)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($HostName, $Port, $null, $null)
        $connected = $async.AsyncWaitHandle.WaitOne(1000, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($async)
            $client.Close()
            return $true
        }
        $client.Close()
        return $false
    } catch {
        return $false
    }
}

function Wait-HttpOk {
    param([string]$Url, [int]$TimeoutSeconds = 20)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 3
            if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 300) {
                return $true
            }
        } catch {
            Start-Sleep -Milliseconds 400
        }
    }
    return $false
}

function Get-EnvValue {
    param([string]$Path, [string]$Key, [string]$Fallback)
    if (Test-Path $Path) {
        foreach ($line in (Get-Content -Path $Path -ErrorAction SilentlyContinue)) {
            $trimmed = $line.Trim()
            if ($trimmed.StartsWith("#") -or -not $trimmed.Contains("=")) { continue }
            $parts = $trimmed.Split("=", 2)
            if ($parts[0].Trim() -eq $Key) {
                $val = $parts[1].Trim()
                if ($val) { return $val }
            }
        }
    }
    return $Fallback
}

function Start-DemoProcess {
    param(
        [string]$Name,
        [int]$Port,
        [string]$WorkingDirectory,
        [string]$FilePath,
        [string[]]$ArgumentList,
        [hashtable]$ExtraEnv = @{}
    )

    if (Test-PortOpen -Port $Port) {
        Write-Host ("[SKIP] {0} - port {1} is already in use." -f $Name, $Port) -ForegroundColor Yellow
        return $null
    }

    $saved = @{}
    foreach ($k in $ExtraEnv.Keys) {
        $saved[$k] = [Environment]::GetEnvironmentVariable($k, "Process")
        [Environment]::SetEnvironmentVariable($k, $ExtraEnv[$k], "Process")
    }

    try {
        $stdout = Join-Path $LogDir "$Name.log"
        $stderr = Join-Path $LogDir "$Name.err.log"
        $proc = Start-Process `
            -FilePath $FilePath `
            -ArgumentList $ArgumentList `
            -WorkingDirectory $WorkingDirectory `
            -WindowStyle Hidden `
            -RedirectStandardOutput $stdout `
            -RedirectStandardError $stderr `
            -PassThru
        Write-Host ("[START] {0} (PID {1}, port {2})" -f $Name, $proc.Id, $Port) -ForegroundColor Cyan
        return [PSCustomObject]@{
            name = $Name
            pid  = $proc.Id
            port = $Port
        }
    } finally {
        foreach ($k in $ExtraEnv.Keys) {
            [Environment]::SetEnvironmentVariable($k, $saved[$k], "Process")
        }
    }
}

Write-Host "=== HoneyTrace Hackathon Demo Launcher ===" -ForegroundColor Green

# 1. Check PostgreSQL
if (-not (Test-PortOpen -Port 5432)) {
    Write-Host "[ERROR] PostgreSQL is not reachable on 127.0.0.1:5432. Start PostgreSQL first." -ForegroundColor Red
    exit 1
}
Write-Host "[OK] PostgreSQL reachable on 127.0.0.1:5432" -ForegroundColor Green

# Load matching sensor heartbeat tokens (never printed)
$hbHttp = Get-EnvValue -Path $BackendEnvPath -Key "SENSOR_HEARTBEAT_TOKEN_HTTP" -Fallback "honeytrace-dev-only-http-heartbeat-token-change-me"
$hbDb   = Get-EnvValue -Path $BackendEnvPath -Key "SENSOR_HEARTBEAT_TOKEN_DATABASE" -Fallback "honeytrace-dev-only-db-heartbeat-token-change-me"
$hbSsh  = Get-EnvValue -Path $BackendEnvPath -Key "SENSOR_HEARTBEAT_TOKEN_SSH" -Fallback "honeytrace-dev-only-ssh-heartbeat-token-change-me"

$configuredAi = (Get-EnvValue -Path $BackendEnvPath -Key "AI_PROVIDER" -Fallback "groq").ToLower()
$allowedProviders = @("groq", "nvidia", "openrouter", "gemini", "openai", "anthropic")
if ($allowedProviders -notcontains $configuredAi) {
    Write-Host ("[ERROR] Unsupported AI_PROVIDER '{0}' in backend\.env. Expected: {1}" -f $configuredAi, ($allowedProviders -join ", ")) -ForegroundColor Red
    exit 1
}
Write-Host ("[INFO] AI provider configured: {0}" -f $configuredAi) -ForegroundColor Gray

# Preserve any previously recorded launcher PIDs
$started = @()
if (Test-Path $PidFile) {
    try {
        $existing = Get-Content $PidFile -Raw | ConvertFrom-Json
        if ($existing) { $started += @($existing) }
    } catch { }
}

# 2. HoneyTrace Backend (:8003)
$p = Start-DemoProcess `
    -Name "honeytrace-backend" `
    -Port 8003 `
    -WorkingDirectory (Join-Path $HoneyTraceRoot "backend") `
    -FilePath (Join-Path $HoneyTraceRoot "backend\.venv\Scripts\python.exe") `
    -ArgumentList @("-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8003")
if ($p) { $started += $p }

if (-not (Wait-HttpOk -Url "http://127.0.0.1:8003/health" -TimeoutSeconds 25)) {
    Write-Host "[ERROR] HoneyTrace Backend failed health check on port 8003." -ForegroundColor Red
    $started | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8
    exit 1
}

# 3. Decoy Sensors (:8001, :8002, :2222)
$p = Start-DemoProcess `
    -Name "http-honeypot" `
    -Port 8001 `
    -WorkingDirectory (Join-Path $TestingRoot "http-honeypot") `
    -FilePath "python" `
    -ArgumentList @("-m", "app.main") `
    -ExtraEnv @{ "SENSOR_HEARTBEAT_TOKEN_HTTP" = $hbHttp }
if ($p) { $started += $p }

$p = Start-DemoProcess `
    -Name "database-decoy" `
    -Port 8002 `
    -WorkingDirectory (Join-Path $TestingRoot "database-decoy") `
    -FilePath "python" `
    -ArgumentList @("-m", "app.main") `
    -ExtraEnv @{ "SENSOR_HEARTBEAT_TOKEN_DATABASE" = $hbDb }
if ($p) { $started += $p }

$p = Start-DemoProcess `
    -Name "ssh-decoy" `
    -Port 2222 `
    -WorkingDirectory (Join-Path $TestingRoot "ssh-decoy") `
    -FilePath "python" `
    -ArgumentList @("-m", "app.main") `
    -ExtraEnv @{ "SENSOR_HEARTBEAT_TOKEN_SSH" = $hbSsh }
if ($p) { $started += $p }

# 4. Relocated ShopKart (:8000)
$p = Start-DemoProcess `
    -Name "shopkart" `
    -Port 8000 `
    -WorkingDirectory (Join-Path $HoneyTraceRoot "shopkart") `
    -FilePath (Join-Path $HoneyTraceRoot "shopkart\.venv\Scripts\python.exe") `
    -ArgumentList @("-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000")
if ($p) { $started += $p }

# 5. HoneyTrace Frontend (:5173)
$p = Start-DemoProcess `
    -Name "honeytrace-frontend" `
    -Port 5173 `
    -WorkingDirectory (Join-Path $HoneyTraceRoot "frontend") `
    -FilePath "cmd.exe" `
    -ArgumentList @("/c", "npm run dev -- --host 127.0.0.1 --port 5173")
if ($p) { $started += $p }

$started | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8

# 6. Verify all endpoints
$httpOk = Wait-HttpOk -Url "http://127.0.0.1:8001/" -TimeoutSeconds 15
$dbOk = Wait-HttpOk -Url "http://127.0.0.1:8002/health" -TimeoutSeconds 15
$shopOk = Wait-HttpOk -Url "http://127.0.0.1:8000/" -TimeoutSeconds 15
$feOk = Wait-HttpOk -Url "http://127.0.0.1:5173/" -TimeoutSeconds 20
$sshOk = Test-PortOpen -Port 2222

Write-Host ""
Write-Host "=== Service Readiness ===" -ForegroundColor Green
Write-Host ("  PostgreSQL          :5432  -> ONLINE")
Write-Host ("  HoneyTrace Backend  :8003  -> ONLINE")
Write-Host ("  HTTP Honeypot       :8001  -> {0}" -f ($(if ($httpOk) { "ONLINE" } else { "FAILED" })))
Write-Host ("  Database Decoy      :8002  -> {0}" -f ($(if ($dbOk) { "ONLINE" } else { "FAILED" })))
Write-Host ("  SSH Decoy           :2222  -> {0}" -f ($(if ($sshOk) { "ONLINE" } else { "FAILED" })))
Write-Host ("  ShopKart            :8000  -> {0}" -f ($(if ($shopOk) { "ONLINE" } else { "FAILED" })))
Write-Host ("  HoneyTrace Frontend :5173  -> {0}" -f ($(if ($feOk) { "ONLINE" } else { "FAILED" })))

# 7. Check authenticated sensor heartbeats
Start-Sleep -Seconds 2
try {
    $sensors = Invoke-RestMethod -Uri "http://127.0.0.1:8003/api/v1/sensors/health" -TimeoutSec 5
    Write-Host ""
    Write-Host "=== Sensor Heartbeats ===" -ForegroundColor Green
    foreach ($s in $sensors) {
        Write-Host ("  {0,-16} status={1,-7} failures={2} pending={3}" -f $s.sensor_id, $s.status, $s.consecutive_forwarding_failures, $s.pending_event_count)
    }
} catch {
    Write-Host "[WARN] Could not fetch sensor health status yet." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Logs: $LogDir" -ForegroundColor Gray
Write-Host "Demo UI: http://127.0.0.1:5173/demo" -ForegroundColor Cyan

if (-not $NoBrowser -and $feOk) {
    Start-Process "http://127.0.0.1:5173/demo"
}
