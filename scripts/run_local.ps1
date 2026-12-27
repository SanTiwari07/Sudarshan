# -----------------------------------------------------------------------------
#  SUDARSHAN -- Native Local Stack Runner (No Docker, 127.0.0.1 only)
#
#  Starts the analysis-engine and FastAPI gateway natively using .venv and
#  SQLite, with a freshly generated shared internal token, waits on both
#  /health endpoints, optionally starts the Vite frontend dev server when
#  frontend\node_modules exists, and stops all started processes cleanly.
#
#  Usage:
#    .\scripts\run_local.ps1
#    .\scripts\run_local.ps1 -GatewayPort 8000 -EnginePort 8001
#    .\scripts\run_local.ps1 -Sandbox    # also start the Android emulator
#    .\scripts\run_local.ps1 -NoFrontend
#    .\scripts\run_local.ps1 -DbPath C:\path\to\local.db -UploadsDir C:\path\to\uploads
#    .\scripts\run_local.ps1 -SelfTest   # start, verify /health, and stop cleanly
# -----------------------------------------------------------------------------

[CmdletBinding()]
param(
    [int]$GatewayPort = 8000,
    [int]$EnginePort = 8001,
    [int]$FrontendPort = 5173,
    [string]$DbPath = "",
    [string]$UploadsDir = "",
    [int]$HealthTimeoutSeconds = 45,
    [switch]$Sandbox,
    [string]$SandboxAvd = "Sudarshan_Sandbox",
    [switch]$NoFrontend,
    [switch]$SelfTest
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
$BindHost = "127.0.0.1"

if (-not (Test-Path $VenvPython)) {
    Write-Host "[ERROR] Virtual environment Python not found at: $VenvPython" -ForegroundColor Red
    Write-Host "        Create .venv and install dependencies before running this script." -ForegroundColor DarkGray
    exit 1
}

function New-RandomHexSecret {
    param([int]$NumBytes = 32)
    $bytes = New-Object byte[] $NumBytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
}

function Read-DotEnvToMap {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path $Path)) { return $map }
    foreach ($rawLine in (Get-Content -Path $Path -Encoding UTF8)) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith("#")) { continue }
        $eq = $line.IndexOf("=")
        if ($eq -lt 1) { continue }
        $key = $line.Substring(0, $eq).Trim()
        $val = $line.Substring($eq + 1).Trim()
        if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
            $val = $val.Substring(1, $val.Length - 2)
        }
        $map[$key] = $val
    }
    return $map
}

function Resolve-EnvValue {
    param(
        [string]$Key,
        [hashtable]$DotEnvMap,
        [string]$Default = ""
    )
    $procVal = [Environment]::GetEnvironmentVariable($Key, "Process")
    if (-not [string]::IsNullOrEmpty($procVal)) { return $procVal }
    if ($DotEnvMap.ContainsKey($Key) -and -not [string]::IsNullOrEmpty($DotEnvMap[$Key])) {
        return $DotEnvMap[$Key]
    }
    return $Default
}

function Start-ManagedProcess {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList,
        [string]$WorkingDirectory,
        [hashtable]$EnvironmentOverrides,
        [string]$StdOutLog,
        [string]$StdErrLog
    )
    # Save and temporarily apply child-specific environment variables, then
    # launch via Start-Process so Windows redirects stdout/stderr natively to
    # file handles (avoids PowerShell 5.1 runspace issues with Task::Run).
    $savedEnv = @{}
    foreach ($k in $EnvironmentOverrides.Keys) {
        $savedEnv[$k] = [Environment]::GetEnvironmentVariable($k, "Process")
        [Environment]::SetEnvironmentVariable($k, [string]$EnvironmentOverrides[$k], "Process")
    }
    try {
        $proc = Start-Process `
            -FilePath $FilePath `
            -ArgumentList $ArgumentList `
            -WorkingDirectory $WorkingDirectory `
            -RedirectStandardOutput $StdOutLog `
            -RedirectStandardError $StdErrLog `
            -NoNewWindow `
            -PassThru
    } finally {
        foreach ($k in $savedEnv.Keys) {
            [Environment]::SetEnvironmentVariable($k, $savedEnv[$k], "Process")
        }
    }

    return [PSCustomObject]@{
        Process = $proc
        OutLog  = $StdOutLog
        ErrLog  = $StdErrLog
    }
}

function Stop-ManagedProcess {
    param([object]$Handle, [string]$Label)
    if ($null -eq $Handle -or $null -eq $Handle.Process) { return }
    $proc = $Handle.Process
    try {
        if (-not $proc.HasExited) {
            # Kill entire child process tree (e.g. npm/vite or uvicorn children)
            $null = & taskkill.exe /PID $proc.Id /T /F 2>$null
            $proc.WaitForExit(5000) | Out-Null
            Write-Host "  Stopped $Label (PID $($proc.Id))" -ForegroundColor DarkGray
        }
    } catch {
        try { if (-not $proc.HasExited) { $proc.Kill() } } catch { }
    } finally {
        try { $proc.Dispose() } catch { }
    }
}

function Wait-ForHealth {
    param(
        [string]$Url,
        [string]$Name,
        [System.Diagnostics.Process]$Process,
        [int]$TimeoutSeconds
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ($Process.HasExited) {
            throw "$Name exited prematurely with code $($Process.ExitCode)."
        }
        try {
            $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
            if ($resp.StatusCode -eq 200) {
                return $true
            }
        } catch {
            # Service still starting
        }
        Start-Sleep -Milliseconds 300
    }
    throw "$Name did not become healthy at $Url within ${TimeoutSeconds}s."
}

function Build-StaticEngine {
    # Without the Rust reader scans still work, through the slower Python one.
    # Cargo returns at once when the build is current. An old one is not harmless:
    # the services reject its output and quietly fall back to Python.
    $crate = Join-Path $Root "rust-engine"
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Write-Host "      INFO Rust is not installed -- static scans will be slower (https://rustup.rs)." -ForegroundColor DarkGray
        return
    }
    Write-Host "[+]   Building the Rust engine (slow on the first run only) ..." -ForegroundColor Yellow
    $build = Start-Process -FilePath "cargo" -WorkingDirectory $crate -NoNewWindow -Wait -PassThru `
        -ArgumentList @("build", "--release", "--locked")
    if ($build.ExitCode -ne 0) {
        Write-Host "      WARN build failed -- continuing with the slower Python reader." -ForegroundColor Yellow
    }
}

function Start-SandboxEmulator {
    # Returns the emulator's process (null when one was already running).
    param([string]$Avd, [string]$LogDir, [int]$TimeoutSeconds = 240)

    $sdk = @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT, (Join-Path $env:LOCALAPPDATA "Android\Sdk")) |
        Where-Object { $_ -and (Test-Path (Join-Path $_ "emulator\emulator.exe")) } |
        Select-Object -First 1
    if (-not $sdk) { throw "Android SDK not found. Install Android Studio, or set ANDROID_HOME." }
    $adb = Join-Path $sdk "platform-tools\adb.exe"
    $emulator = Join-Path $sdk "emulator\emulator.exe"

    $proc = $null
    $online = & $adb devices | Select-String "^emulator-\d+\s+device"
    if (-not $online) {
        if ((& $emulator -list-avds) -notcontains $Avd) {
            throw ("No emulator named '$Avd'. Create one in Android Studio > Device Manager with an " +
                "Android 14 x86_64 'Google APIs' image. 'Google Play' images block root, so the " +
                "sandbox cannot use them.")
        }
        $proc = Start-Process -FilePath $emulator -PassThru -NoNewWindow `
            -ArgumentList @("-avd", $Avd, "-no-window", "-no-audio", "-no-boot-anim",
                "-gpu", "swiftshader_indirect", "-memory", "2048") `
            -RedirectStandardOutput (Join-Path $LogDir "emulator.out.log") `
            -RedirectStandardError (Join-Path $LogDir "emulator.err.log")
        # Without this PowerShell 5.1 loses the exit code of a finished process.
        $null = $proc.Handle
    }
    try {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ((Get-Date) -lt $deadline) {
            if ($proc -and $proc.HasExited) { throw "Emulator exited. Check $LogDir\emulator.err.log" }
            $line = & $adb devices | Select-String "^(emulator-\d+)\s+device" | Select-Object -First 1
            if ($line) {
                $serial = $line.Matches[0].Groups[1].Value
                if ("$(& $adb -s $serial shell getprop sys.boot_completed)".Trim() -eq "1") {
                    $null = & $adb -s $serial root
                    return [PSCustomObject]@{ Process = $proc; Serial = $serial }
                }
            }
            Start-Sleep -Seconds 2
        }
        throw "Emulator did not finish starting within ${TimeoutSeconds}s."
    } catch {
        if ($proc) { Stop-ManagedProcess -Handle ([PSCustomObject]@{ Process = $proc }) -Label "emulator" }
        throw
    }
}

# ── Resolve configuration (never print secret values) ────────────────────────
$dotEnv = Read-DotEnvToMap -Path (Join-Path $Root ".env")

$dataDir = Join-Path $Root "data"
if ([string]::IsNullOrWhiteSpace($DbPath)) {
    # An existing backend database keeps its accounts and cases.
    $defaultDb = Join-Path $Root "backend\sudarshan.db"
    if ($SelfTest -or -not (Test-Path $defaultDb)) { $defaultDb = Join-Path $dataDir "sudarshan_local.db" }
    $DbPath = Resolve-EnvValue -Key "SUDARSHAN_DB_PATH" -DotEnvMap $dotEnv -Default $defaultDb
}
if ([string]::IsNullOrWhiteSpace($UploadsDir)) {
    $UploadsDir = Resolve-EnvValue -Key "UPLOADS_DIR" -DotEnvMap $dotEnv -Default (Join-Path $dataDir "uploads_local")
}
$logsDir = Join-Path $dataDir "logs"
New-Item -ItemType Directory -Force -Path $logsDir | Out-Null
New-Item -ItemType Directory -Force -Path $UploadsDir | Out-Null

$jwtSecret = Resolve-EnvValue -Key "JWT_SECRET_KEY" -DotEnvMap $dotEnv
if ([string]::IsNullOrWhiteSpace($jwtSecret)) {
    $jwtSecret = New-RandomHexSecret -NumBytes 48
}

# Always share a fresh (or configured) internal token between gateway and engine.
$internalToken = Resolve-EnvValue -Key "ANALYSIS_ENGINE_INTERNAL_TOKEN" -DotEnvMap $dotEnv
if ([string]::IsNullOrWhiteSpace($internalToken)) {
    $internalToken = New-RandomHexSecret -NumBytes 32
}

$mobsfEnabled = Resolve-EnvValue -Key "SUDARSHAN_ENABLE_MOBSF" -DotEnvMap $dotEnv -Default "false"
$corsOrigins = Resolve-EnvValue -Key "CORS_ALLOW_ORIGINS" -DotEnvMap $dotEnv -Default "http://localhost:$FrontendPort,http://127.0.0.1:$FrontendPort"

$sharedEnv = @{
    "PYTHONIOENCODING"               = "utf-8"
    "UPLOADS_DIR"                    = $UploadsDir
    "ANALYSIS_ENGINE_INTERNAL_TOKEN" = $internalToken
    "SUDARSHAN_ENABLE_MOBSF"         = $mobsfEnabled
    "DATABASE_URL"                   = ""
}

$engineEnv = $sharedEnv.Clone()
$engineEnv["PYTHONPATH"] = (Join-Path $Root "analysis-engine") + ";" + (Join-Path $Root "shared")

$gatewayEnv = $sharedEnv.Clone()
$gatewayEnv["PYTHONPATH"]          = (Join-Path $Root "backend") + ";" + (Join-Path $Root "shared")
$gatewayEnv["SUDARSHAN_DB_PATH"]   = $DbPath
$gatewayEnv["JWT_SECRET_KEY"]      = $jwtSecret
$gatewayEnv["ANALYSIS_ENGINE_URL"] = "http://${BindHost}:${EnginePort}"
$gatewayEnv["CORS_ALLOW_ORIGINS"]  = $corsOrigins

$engineUrl   = "http://${BindHost}:${EnginePort}"
$gatewayUrl  = "http://${BindHost}:${GatewayPort}"
$frontendUrl = "http://${BindHost}:${FrontendPort}"

$engineHandle   = $null
$gatewayHandle  = $null
$frontendHandle = $null
$emulatorHandle = $null

Write-Host ""
Write-Host "SUDARSHAN Native Local Stack (127.0.0.1 only, SQLite)" -ForegroundColor Cyan
Write-Host "  SQLite DB: $DbPath" -ForegroundColor DarkGray
Write-Host "  Uploads:   $UploadsDir" -ForegroundColor DarkGray
Write-Host "  Auth:      shared internal token generated/loaded (redacted)" -ForegroundColor DarkGray
Write-Host ""

try {
    Build-StaticEngine
    if ($Sandbox) {
        Write-Host "[+]   Starting the sandbox emulator (first boot can take a few minutes) ..." -ForegroundColor Yellow
        $emulatorHandle = Start-SandboxEmulator -Avd $SandboxAvd -LogDir $logsDir
        foreach ($k in "SANDBOX_PROVIDER", "ANDROID_SANDBOX_PROVIDER") { $engineEnv[$k] = "android_avd" }
        foreach ($k in "DEVICE_SERIAL", "ANDROID_DEVICE_SERIAL") { $engineEnv[$k] = $emulatorHandle.Serial }
        Write-Host "      OK  sandbox ready ($($emulatorHandle.Serial))" -ForegroundColor Green
    }

    Write-Host "[1/2] Starting analysis-engine on $engineUrl ..." -ForegroundColor Yellow
    $engineHandle = Start-ManagedProcess `
        -FilePath $VenvPython `
        -ArgumentList @("-m", "uvicorn", "app.main:app", "--app-dir", "analysis-engine", "--host", $BindHost, "--port", "$EnginePort") `
        -WorkingDirectory $Root `
        -EnvironmentOverrides $engineEnv `
        -StdOutLog (Join-Path $logsDir "engine.out.log") `
        -StdErrLog (Join-Path $logsDir "engine.err.log")

    Wait-ForHealth -Url "$engineUrl/health" -Name "analysis-engine" -Process $engineHandle.Process -TimeoutSeconds $HealthTimeoutSeconds | Out-Null
    Write-Host "      OK  analysis-engine healthy ($engineUrl/health)" -ForegroundColor Green

    Write-Host "[2/2] Starting FastAPI gateway on $gatewayUrl ..." -ForegroundColor Yellow
    $gatewayHandle = Start-ManagedProcess `
        -FilePath $VenvPython `
        -ArgumentList @("-m", "uvicorn", "app.main:app", "--app-dir", "backend", "--host", $BindHost, "--port", "$GatewayPort") `
        -WorkingDirectory $Root `
        -EnvironmentOverrides $gatewayEnv `
        -StdOutLog (Join-Path $logsDir "gateway.out.log") `
        -StdErrLog (Join-Path $logsDir "gateway.err.log")

    Wait-ForHealth -Url "$gatewayUrl/health" -Name "gateway" -Process $gatewayHandle.Process -TimeoutSeconds $HealthTimeoutSeconds | Out-Null
    Write-Host "      OK  gateway healthy ($gatewayUrl/health)" -ForegroundColor Green

    $frontendDir = Join-Path $Root "frontend"
    $nodeModules = Join-Path $frontendDir "node_modules"
    $npmCmd = Get-Command npm.cmd -ErrorAction SilentlyContinue
    if (-not $NoFrontend -and -not $SelfTest -and (Test-Path $nodeModules) -and $npmCmd) {
        Write-Host "[+]   Starting frontend dev server on $frontendUrl ..." -ForegroundColor Yellow
        $frontendHandle = Start-ManagedProcess `
            -FilePath $npmCmd.Source `
            -ArgumentList @("run", "dev", "--", "--host", $BindHost, "--port", "$FrontendPort") `
            -WorkingDirectory $frontendDir `
            -EnvironmentOverrides @{ "VITE_API_URL" = "$gatewayUrl/api/v1" } `
            -StdOutLog (Join-Path $logsDir "frontend.out.log") `
            -StdErrLog (Join-Path $logsDir "frontend.err.log")
    } elseif (-not $NoFrontend -and -not $SelfTest) {
        Write-Host "      INFO frontend\node_modules not present -- skipping frontend dev server." -ForegroundColor DarkGray
    }

    Write-Host ""
    Write-Host "Services running:" -ForegroundColor Cyan
    Write-Host "  Gateway API:     $gatewayUrl" -ForegroundColor White
    Write-Host "  OpenAPI Docs:    $gatewayUrl/docs" -ForegroundColor White
    Write-Host "  Analysis Engine: $engineUrl" -ForegroundColor White
    if ($null -ne $frontendHandle) {
        Write-Host "  Frontend UI:     $frontendUrl" -ForegroundColor White
    }
    Write-Host "  Logs:            $logsDir" -ForegroundColor DarkGray
    Write-Host ""

    if ($SelfTest) {
        Write-Host "SelfTest passed -- shutting down cleanly." -ForegroundColor Green
        exit 0
    }

    Write-Host "Press Ctrl+C to stop all services." -ForegroundColor DarkGray
    while ($true) {
        if ($engineHandle.Process.HasExited) {
            throw "analysis-engine exited unexpectedly (code $($engineHandle.Process.ExitCode)). Check $($engineHandle.ErrLog)"
        }
        if ($gatewayHandle.Process.HasExited) {
            throw "gateway exited unexpectedly (code $($gatewayHandle.Process.ExitCode)). Check $($gatewayHandle.ErrLog)"
        }
        Start-Sleep -Seconds 1
    }
} finally {
    Write-Host ""
    Write-Host "Stopping SUDARSHAN local services..." -ForegroundColor Yellow
    Stop-ManagedProcess -Handle $frontendHandle -Label "frontend"
    Stop-ManagedProcess -Handle $gatewayHandle  -Label "gateway"
    Stop-ManagedProcess -Handle $engineHandle   -Label "analysis-engine"
    Stop-ManagedProcess -Handle $emulatorHandle -Label "sandbox emulator"
    Write-Host "All services stopped." -ForegroundColor Green
}
