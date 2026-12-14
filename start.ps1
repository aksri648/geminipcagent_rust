# =============================================================================
#  Gemini PC Agent - start / stop / status / doctor / gui (Windows, Rust)
#
#  Usage:
#     powershell -ExecutionPolicy Bypass -File start.ps1
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Stop
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Status
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Doctor [-Json]
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Bundle [-Output path]
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Gui
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Mode tailscale
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Mode cloudflare
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Port 8790
# =============================================================================

param(
    [switch]$Stop,
    [switch]$Status,
    [switch]$Doctor,
    [switch]$Json,
    [switch]$Bundle,
    [switch]$Gui,
    [string]$Output = "",
    [ValidateSet("tailscale", "cloudflare", "none")]
    [string]$Mode = "tailscale",
    [ValidateSet("public", "private")]
    [string]$Expose = "",
    [int]$Port = 0,
    [int]$HttpsPort = 0,
    [int]$AdminPort = 0
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

function Resolve-AgentBinary {
    $candidates = @(
        (Join-Path $Root "gemini-pc-agent.exe"),
        (Join-Path $Root "target\release\gemini-pc-agent.exe"),
        (Join-Path $Root "target\debug\gemini-pc-agent.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    $cmd = Get-Command gemini-pc-agent.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

$Bin = Resolve-AgentBinary
if (-not $Bin) {
    Write-Error "gemini-pc-agent.exe not found. Run .\setup.ps1 first."
    exit 1
}

if ($Gui) {
    & $Bin --base-dir $Root gui
    exit $LASTEXITCODE
}

if ($Doctor) {
    $docArgs = @("--base-dir", $Root, "doctor")
    if ($Json) { $docArgs += "--json" }
    & $Bin @docArgs
    exit $LASTEXITCODE
}

if ($Bundle) {
    $docArgs = @("--base-dir", $Root, "doctor", "--bundle")
    if ($Output) { $docArgs += @("--output", $Output) }
    & $Bin @docArgs
    exit $LASTEXITCODE
}

if ($Stop) {
    & $Bin --base-dir $Root stop
    & $Bin --base-dir $Root tailscale teardown 2>$null | Out-Null
    exit 0
}

if ($Status) {
    & $Bin --base-dir $Root status
    exit $LASTEXITCODE
}

if ($HttpsPort -ne 0) {
    if ($HttpsPort -notin @(443, 8443, 10000)) {
        Write-Error "INVALID CONFIG: tunnel.https_port must be 443, 8443, or 10000 (got $HttpsPort)."
        exit 1
    }
    & $Bin --base-dir $Root config set tunnel.https_port "$HttpsPort"
}
if ($PSBoundParameters.ContainsKey("Mode")) {
    & $Bin --base-dir $Root config set tunnel.mode $Mode
}
if ($Expose) {
    & $Bin --base-dir $Root config set tunnel.expose $Expose
}
if ($Port -gt 0) {
    & $Bin --base-dir $Root config set server.port "$Port"
    & $Bin --base-dir $Root config set tunnel.target_port "$Port"
}
if ($AdminPort -gt 0) {
    & $Bin --base-dir $Root config set admin.port "$AdminPort"
}

$EffectiveMode = (& $Bin --base-dir $Root config get tunnel.mode | Select-Object -First 1).Trim()
$EffectivePort = [int](& $Bin --base-dir $Root config get server.port | Select-Object -First 1)
$EffectiveAdminPort = [int](& $Bin --base-dir $Root config get admin.port | Select-Object -First 1)

if ($EffectivePort -eq $EffectiveAdminPort) {
    Write-Error "SECURITY REFUSAL: admin.port ($EffectiveAdminPort) must NOT equal MCP/tunnel port ($EffectivePort)."
    exit 1
}

# Preflight Tailscale conflict check BEFORE stopping any running agent
if ($EffectiveMode -eq "tailscale") {
    $tsOut = & $Bin --base-dir $Root tailscale apply 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Tailscale pre-flight conflict or apply failure:`n$($tsOut -join "`n")"
        exit 1
    }
}

& $Bin --base-dir $Root start
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

$UrlFile = Join-Path $Root "public-url.txt"
$mcpUrl = "http://127.0.0.1:$EffectivePort/mcp"
if (Test-Path $UrlFile) {
    $pub = (Get-Content $UrlFile -Raw).Trim().TrimEnd("/")
    if ($pub) {
        $pub = ($pub.TrimEnd("/") -replace '/mcp$', '')
        $mcpUrl = "$pub/mcp"
        try {
            $clipTmp = Join-Path $env:TEMP "gemini_clip_$([guid]::NewGuid().ToString('N')).txt"
            [System.IO.File]::WriteAllText($clipTmp, $mcpUrl, (New-Object System.Text.UTF8Encoding $false))
            cmd /c "clip < `"$clipTmp`"" | Out-Null
            Remove-Item $clipTmp -Force -ErrorAction SilentlyContinue
        } catch { }
    }
}

Write-Output "MCP_Endpoint: $mcpUrl"
Write-Output "Admin_UI: http://127.0.0.1:$EffectiveAdminPort (localhost only)"
