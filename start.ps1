param(
    [Nullable[int]]$FunnelPort = $null
)

$ErrorActionPreference = "Stop"

$RepoRoot = $PSScriptRoot
$EnvFile = Join-Path $RepoRoot ".env"
$AuditLog = Join-Path $RepoRoot "mcp-audit.log"
$StderrLog = Join-Path $RepoRoot "mcp-stderr.log"

if (-not (Test-Path -LiteralPath $EnvFile)) {
    throw "Missing .env file at $EnvFile. Copy .env.example or initialize .env first."
}

# Verify required CLI tools up front.
$UvCmd = Get-Command uv -ErrorAction SilentlyContinue
if (-not $UvCmd) {
    throw "uv CLI was not found in PATH. Install uv before running start.ps1."
}
$TailscaleCmd = Get-Command tailscale -ErrorAction SilentlyContinue
if (-not $TailscaleCmd) {
    throw "tailscale CLI was not found in PATH. Install Tailscale and sign in before running start.ps1."
}

# Parse .env line-by-line without Invoke-Expression and WITHOUT exporting secrets
# into the process environment (so child tools like tailscale never inherit OAuth secrets).
$EnvMap = @{}
foreach ($rawLine in Get-Content -LiteralPath $EnvFile -Encoding UTF8) {
    $trimmed = $rawLine.Trim()
    if (-not $trimmed -or $trimmed.StartsWith("#")) {
        continue
    }
    if ($rawLine -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
        $key = $matches[1]
        $val = $matches[2].Trim()
        if ($val.Length -ge 2 -and (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'")))) {
            $val = $val.Substring(1, $val.Length - 2)
        }
        $EnvMap[$key] = $val
    }
}

# Respect pre-existing process environment variables over .env entries.
foreach ($knownKey in @("PUBLIC_BASE_URL", "ALLOWED_PROJECT_ROOT", "MCP_PORT", "FUNNEL_PORT", "OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OWNER_APPROVAL_PASSPHRASE")) {
    $procVal = [Environment]::GetEnvironmentVariable($knownKey, "Process")
    if ($null -ne $procVal) {
        $EnvMap[$knownKey] = $procVal
    }
}

$PublicBaseUrl = $EnvMap["PUBLIC_BASE_URL"]
if (-not $PublicBaseUrl) {
    $PublicBaseUrl = ""
}
$PublicBaseUrl = $PublicBaseUrl.Trim()
if (
    [string]::IsNullOrWhiteSpace($PublicBaseUrl) -or
    $PublicBaseUrl -ieq "https://your-machine.your-tailnet.ts.net" -or
    $PublicBaseUrl -ieq "https://mcp-local.yourdomain.com"
) {
    throw "Set PUBLIC_BASE_URL in .env to your real https://<machine>.<tailnet>.ts.net URL before starting."
}
if ($PublicBaseUrl.EndsWith("/")) {
    throw "PUBLIC_BASE_URL must not have a trailing slash."
}
if ($PublicBaseUrl -match '\s') {
    throw "PUBLIC_BASE_URL must not contain whitespace."
}
$ParsedUri = $null
if (
    -not [System.Uri]::TryCreate($PublicBaseUrl, [System.UriKind]::Absolute, [ref]$ParsedUri) -or
    $ParsedUri.Scheme -ne "https" -or
    [string]::IsNullOrWhiteSpace($ParsedUri.Host) -or
    -not [string]::IsNullOrEmpty($ParsedUri.UserInfo) -or
    $ParsedUri.AbsolutePath -ne "/" -or
    -not [string]::IsNullOrEmpty($ParsedUri.Query) -or
    -not [string]::IsNullOrEmpty($ParsedUri.Fragment) -or
    $ParsedUri.Port -lt 1 -or
    $ParsedUri.Port -gt 65535
) {
    throw "PUBLIC_BASE_URL must be a valid https:// origin without userinfo, path, query, fragment, or trailing slash."
}

$RawRoot = $EnvMap["ALLOWED_PROJECT_ROOT"]
if ([string]::IsNullOrWhiteSpace($RawRoot) -or $RawRoot -eq "/path/to/your-target-git-repo") {
    throw "Set ALLOWED_PROJECT_ROOT in .env to your target Git repository path before starting."
}
if (-not (Test-Path -LiteralPath $RawRoot -PathType Container)) {
    throw "ALLOWED_PROJECT_ROOT does not exist or is not a directory: $RawRoot"
}

$ResolvedRoot = (Resolve-Path -LiteralPath $RawRoot).ProviderPath.TrimEnd("\", "/")
$ResolvedHome = (Resolve-Path -LiteralPath $HOME).ProviderPath.TrimEnd("\", "/")
$DriveRoot = [System.IO.Path]::GetPathRoot($ResolvedRoot).TrimEnd("\", "/")
$ResolvedRepo = (Resolve-Path -LiteralPath $RepoRoot).ProviderPath.TrimEnd("\", "/")

if ($ResolvedRoot -ieq $ResolvedHome) {
    throw "ALLOWED_PROJECT_ROOT must not be your home directory ($HOME)."
}
if ($ResolvedRoot -ieq $DriveRoot) {
    throw "ALLOWED_PROJECT_ROOT must not be a drive root ($DriveRoot)."
}
if (
    $ResolvedRoot -ieq $ResolvedRepo -or
    $ResolvedRepo.StartsWith($ResolvedRoot + "\", [System.StringComparison]::OrdinalIgnoreCase) -or
    $ResolvedRoot.StartsWith($ResolvedRepo + "\", [System.StringComparison]::OrdinalIgnoreCase)
) {
    throw "ALLOWED_PROJECT_ROOT must not equal, contain, or reside inside the gemini-local-mcp directory."
}
if (-not (Test-Path -LiteralPath (Join-Path $ResolvedRoot ".git"))) {
    throw "ALLOWED_PROJECT_ROOT must be a Git repository or worktree (missing .git)."
}

$McpPort = 8765
if ($EnvMap.ContainsKey("MCP_PORT") -and -not [string]::IsNullOrWhiteSpace($EnvMap["MCP_PORT"])) {
    $parsedMcpPort = 0
    if (-not [int]::TryParse($EnvMap["MCP_PORT"].Trim(), [ref]$parsedMcpPort) -or $parsedMcpPort -lt 1 -or $parsedMcpPort -gt 65535) {
        throw "MCP_PORT must be an integer between 1 and 65535 (got '$($EnvMap["MCP_PORT"])')."
    }
    $McpPort = $parsedMcpPort
}

if ($null -eq $FunnelPort) {
    if ($EnvMap.ContainsKey("FUNNEL_PORT") -and -not [string]::IsNullOrWhiteSpace($EnvMap["FUNNEL_PORT"])) {
        $parsedFunnelPort = 0
        if (-not [int]::TryParse($EnvMap["FUNNEL_PORT"].Trim(), [ref]$parsedFunnelPort)) {
            throw "FUNNEL_PORT must be 443, 8443, or 10000 (got '$($EnvMap["FUNNEL_PORT"])')."
        }
        $FunnelPort = $parsedFunnelPort
    } else {
        $FunnelPort = 443
    }
}
if ([int]$FunnelPort -notin @(443, 8443, 10000)) {
    throw "FunnelPort / FUNNEL_PORT must be 443, 8443, or 10000 (got $FunnelPort)."
}
$FunnelPort = [int]$FunnelPort

foreach ($SecretKey in @("OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OWNER_APPROVAL_PASSPHRASE")) {
    $SecretVal = $EnvMap[$SecretKey]
    if ([string]::IsNullOrWhiteSpace($SecretVal) -or $SecretVal.Trim().Length -lt 12) {
        throw "$SecretKey in .env must be at least 12 characters long. Run 'uv run gemini-local-mcp --init-env' first."
    }
}

if (-not (Test-Path -LiteralPath $AuditLog)) {
    New-Item -ItemType File -Path $AuditLog -Force | Out-Null
}
if (-not (Test-Path -LiteralPath $StderrLog)) {
    New-Item -ItemType File -Path $StderrLog -Force | Out-Null
} elseif ((Get-Item -LiteralPath $StderrLog).Length -ge 5242880) {
    Move-Item -LiteralPath $StderrLog -Destination "${StderrLog}.1" -Force
    New-Item -ItemType File -Path $StderrLog -Force | Out-Null
}

# Restrict ACLs on .env, mcp-audit.log, and mcp-stderr.log to current user.
$Principal = (& whoami 2>$null)
if ($LASTEXITCODE -eq 0 -and $Principal) {
    $Principal = $Principal.Trim()
} else {
    $Principal = ""
}
if (-not $Principal) {
    if ($env:USERDOMAIN -and $env:USERNAME) {
        $Principal = "$($env:USERDOMAIN)\$($env:USERNAME)"
    } else {
        $Principal = $env:USERNAME
    }
}
if ([string]::IsNullOrWhiteSpace($Principal)) {
    throw "Could not resolve current Windows principal to lock sensitive file ACLs."
}

$AclTargets = @($EnvFile, $AuditLog, $StderrLog)
if (Test-Path -LiteralPath "${StderrLog}.1") {
    $AclTargets += "${StderrLog}.1"
}
foreach ($AclTarget in $AclTargets) {
    & icacls $AclTarget /inheritance:r /grant:r "${Principal}:F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to restrict ACL permissions on '$AclTarget' (icacls exit code $LASTEXITCODE)."
    }
}

# Verify Tailscale Running status.
$StatusJson = & $TailscaleCmd.Source status --json 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "tailscale status --json failed: $StatusJson"
}
$TsStatus = $StatusJson | ConvertFrom-Json
if ($TsStatus.BackendState -ne "Running") {
    throw "Tailscale BackendState is '$($TsStatus.BackendState)' (expected 'Running'). Connect Tailscale first."
}

if ($TsStatus.Self -and $TsStatus.Self.DNSName) {
    $DnsName = $TsStatus.Self.DNSName.TrimEnd(".")
    $ExpectedUrl = if ($FunnelPort -eq 443) { "https://$DnsName" } else { "https://${DnsName}:$FunnelPort" }
    if ($PublicBaseUrl -ine $ExpectedUrl) {
        Write-Warning "PUBLIC_BASE_URL ($PublicBaseUrl) does not match Tailscale DNSName ($ExpectedUrl)."
    }
}

& $UvCmd.Source run gemini-local-mcp --check-config
if ($LASTEXITCODE -ne 0) {
    throw "gemini-local-mcp --check-config failed. Fix .env or permissions.json before starting."
}

$HealthUrl = "http://127.0.0.1:$McpPort/health"
$AlreadyRunning = $false
try {
    $existingResp = Invoke-WebRequest -Uri $HealthUrl -UseBasicParsing -TimeoutSec 1
    if ($existingResp.StatusCode -eq 200) {
        $existingObj = $existingResp.Content | ConvertFrom-Json
        if ($existingObj.status -eq "ok") {
            $AlreadyRunning = $true
        }
    }
} catch {
    $AlreadyRunning = $false
}
if ($AlreadyRunning) {
    throw "Port $McpPort is already responding (another server or tray instance may be running)."
}

$TailscaleExe = $TailscaleCmd.Source
$ServerProc = $null
$FunnelProc = $null
$FunnelStarted = $false
$WatchdogPid = $null
$FunnelPidFile = Join-Path ([System.IO.Path]::GetTempPath()) "gemini-local-mcp-funnel-$PID.pid"

try {
    Write-Host "Starting gemini-local-mcp on http://127.0.0.1:$McpPort (audit log: $AuditLog, stderr: $StderrLog)..."
    $ServerProc = Start-Process -FilePath $UvCmd.Source -ArgumentList @("run", "gemini-local-mcp") -WorkingDirectory $RepoRoot -RedirectStandardError $StderrLog -NoNewWindow -PassThru

    $Ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        if ($ServerProc.HasExited) {
            throw "gemini-local-mcp exited prematurely with code $($ServerProc.ExitCode). Check $AuditLog / $StderrLog."
        }
        try {
            $resp = Invoke-WebRequest -Uri $HealthUrl -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200) {
                $healthObj = $resp.Content | ConvertFrom-Json
                if ($healthObj.status -eq "ok") {
                    $Ready = $true
                    break
                }
            }
        } catch {
            # Server not listening yet; sleep below.
        }
        Start-Sleep -Milliseconds 500
    }

    if (-not $Ready) {
        throw "Timed out waiting for $HealthUrl to return {`"status`":`"ok`"}."
    }

    # Launch watchdog detached via WMI/CIM (Win32_Process.Create) so it runs outside
    # the terminal's Job Object / process tree and survives closing PowerShell via X
    # or closing a Windows Terminal / VS Code tab.
    $EscapedTailscale = $TailscaleExe -replace "'", "''"
    $EscapedPidFile = $FunnelPidFile -replace "'", "''"
    $WatchdogScript = @"
Wait-Process -Id $PID -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath '$EscapedPidFile') {
    `$rawPid = (Get-Content -LiteralPath '$EscapedPidFile' -ErrorAction SilentlyContinue | Select-Object -First 1)
    if (`$rawPid -and `$rawPid.Trim() -match '^\d+$') {
        `$fpid = `$rawPid.Trim()
        & taskkill /PID `$fpid /T /F 2>`$null | Out-Null
    }
    Remove-Item -LiteralPath '$EscapedPidFile' -Force -ErrorAction SilentlyContinue
}
& '$EscapedTailscale' funnel --https=$FunnelPort off 2>`$null | Out-Null
& taskkill /PID $($ServerProc.Id) /T /F 2>`$null | Out-Null
"@
    $EncodedWatchdog = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($WatchdogScript))

    try {
        $StartupInfo = New-CimInstance -ClassName Win32_ProcessStartup -Property @{ ShowWindow = [uint16]0 } -ClientOnly
        $CreateResult = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine = "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $EncodedWatchdog"
            ProcessStartupInformation = $StartupInfo
        }
        if ($CreateResult.ReturnValue -eq 0) {
            $WatchdogPid = $CreateResult.ProcessId
        }
    } catch {
        $WatchdogPid = $null
    }

    if (-not $WatchdogPid) {
        Write-Warning "Win32_Process.Create watchdog creation failed; falling back to in-console watchdog (closing window with X may skip Funnel cleanup)."
        $FallbackProc = Start-Process -FilePath "powershell.exe" -WindowStyle Hidden -ArgumentList @("-NoProfile", "-NonInteractive", "-EncodedCommand", $EncodedWatchdog) -PassThru
        $WatchdogPid = $FallbackProc.Id
    }

    Write-Host "Health check passed. Launching Tailscale Funnel on https port $FunnelPort -> http://127.0.0.1:$McpPort ..."
    $FunnelStarted = $true
    $FunnelProc = Start-Process -FilePath $TailscaleExe -ArgumentList @("funnel", "--https=$FunnelPort", "http://127.0.0.1:$McpPort") -NoNewWindow -PassThru
    Set-Content -LiteralPath $FunnelPidFile -Value $FunnelProc.Id -Encoding ASCII

    while (-not $FunnelProc.HasExited -and -not $ServerProc.HasExited) {
        Start-Sleep -Seconds 1
    }
    if ($ServerProc.HasExited) {
        Write-Warning "gemini-local-mcp exited unexpectedly with code $($ServerProc.ExitCode). Tearing down Tailscale Funnel..."
    } elseif ($FunnelProc.HasExited) {
        Write-Warning "Tailscale Funnel exited unexpectedly with code $($FunnelProc.ExitCode). Tearing down MCP server..."
    }
}
finally {
    Write-Host "Shutting down Tailscale Funnel and MCP server..."
    if ($WatchdogPid) {
        Stop-Process -Id $WatchdogPid -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $FunnelPidFile) {
        Remove-Item -LiteralPath $FunnelPidFile -Force -ErrorAction SilentlyContinue
    }
    if ($FunnelProc -and -not $FunnelProc.HasExited) {
        & taskkill /PID $FunnelProc.Id /T /F 2>$null | Out-Null
    }
    if ($FunnelStarted -and $TailscaleExe) {
        & $TailscaleExe funnel --https=$FunnelPort off 2>$null | Out-Null
    }
    if ($ServerProc -and -not $ServerProc.HasExited) {
        & taskkill /PID $ServerProc.Id /T /F 2>$null | Out-Null
    }
}
