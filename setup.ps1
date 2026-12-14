# =============================================================================
#  Gemini PC Agent - First-Time Setup (Windows, Rust + GPUI)
#
#  Run once after downloading/cloning:
#      powershell -ExecutionPolicy Bypass -File .\setup.ps1
# =============================================================================

param(
    [switch]$Headless,
    [switch]$Rebuild
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Output "=== Gemini PC Agent Setup (Windows, Rust + GPUI) ==="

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

$Bin = if (-not $Rebuild) { Resolve-AgentBinary } else { $null }
if ($Bin) {
    Write-Output "[1/4] Using existing binary: $Bin"
} else {
    $cargo = (Get-Command cargo -ErrorAction SilentlyContinue).Source
    if (-not $cargo) {
        Write-Error "cargo not found and no prebuilt gemini-pc-agent.exe exists. Install Rust from https://rustup.rs (rust-toolchain.toml selects nightly for GPUI 0.3.0)."
        exit 1
    }
    $rustcVer = (& rustc --version 2>$null)
    Write-Output "[1/4] Rust toolchain: $rustcVer"
    if ($Headless) {
        Write-Output "[2/4] Building headless Rust binary (--no-default-features)..."
        & $cargo build --release -p gemini-pc-agent --no-default-features
    } else {
        Write-Output "[2/4] Building Rust + GPUI release binary..."
        & $cargo build --release -p gemini-pc-agent
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Cargo build failed."
        exit 1
    }
    $Bin = Join-Path $Root "target\release\gemini-pc-agent.exe"
}

# Generate conservative config.json if missing (never overwrite existing config)
$cfgPath = Join-Path $Root "config.json"
$createdFreshConfig = $false
if (-not (Test-Path $cfgPath)) {
    & $Bin --base-dir $Root config init
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to initialize config.json."
        exit 1
    }
    $createdFreshConfig = $true
    Write-Output "[3/4] Created conservative config.json (default_policy=deny, scope=project, tunnel.expose=private)."
} else {
    Write-Output "[3/4] config.json already exists (kept intact)."
}

# Explicit opt-in for public Tailscale Funnel (interactive fresh install only; default = private)
if ($createdFreshConfig) {
    $isInteractive = $false
    try {
        $isInteractive = [Environment]::UserInteractive -and (-not [Console]::IsInputRedirected)
    } catch {
        $isInteractive = $false
    }
    if ($isInteractive) {
        Write-Output ""
        Write-Output "=== Optional Public Exposure (Tailscale Funnel) ==="
        Write-Output "By default, tunnel.expose is set to 'private' (Tailscale Serve, tailnet-only)."
        Write-Output "WARNING: Enabling public Funnel exposes MCP service (127.0.0.1:8767) on public HTTPS."
        Write-Output "         Anyone outside your tailnet who reaches your Funnel URL can attempt requests (token-gated)."
        Write-Output "         You can disable it anytime in Dashboard -> Settings (Tunnel Expose = private) or 'tailscale funnel --https=443 off'."
        $ans = Read-Host "Enable public Tailscale Funnel now? [y/N]"
        if ($ans -match '^(y|yes)$') {
            & $Bin --base-dir $Root config set tunnel.expose public
            Write-Output "  -> Public Tailscale Funnel enabled (tunnel.expose=public)."
        } else {
            Write-Output "  -> Kept private Tailscale mode (tunnel.expose=private)."
        }
    }
}

# Ensure MCP & Admin tokens (user-only ACL)
Write-Output "[4/4] Ensuring secret tokens exist..."
if (-not (Test-Path (Join-Path $Root "secret-token.txt"))) {
    & $Bin --base-dir $Root new-token
}
if (-not (Test-Path (Join-Path $Root "admin-token.txt"))) {
    & $Bin --base-dir $Root new-token --admin
}

Write-Output ""
Write-Output "=== Setup Complete! ==="
Write-Output "Workspace Onboarding (Least-Privilege Default):"
Write-Output "  - No workspace folders are approved yet (allowed_projects = [])."
Write-Output "  - Project-scoped file, Git, and shell operations are restricted until you add folder(s)"
Write-Output "    in Dashboard -> Security -> Profiles & Scope."
Write-Output ""
Write-Output "Next steps:"
Write-Output "  1. Start the background agent:"
Write-Output "       powershell -ExecutionPolicy Bypass -File .\start.ps1 -Mode tailscale"
Write-Output "     (or -Mode cloudflare for temporary URL, -Mode none for local-only, or -Gui for native GPUI)"
Write-Output "  2. Open Local Admin Dashboard:"
Write-Output "       http://127.0.0.1:8768  (login using token in admin-token.txt)"
Write-Output "  3. Add your project folder(s) under Security -> Profiles & Scope."
Write-Output "  4. Paste the copied MCP URL into Gemini Web -> Settings -> Connected Apps -> Add custom app."
