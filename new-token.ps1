param([switch]$Force, [switch]$Admin)

# Generate or rotate a secret for the MCP endpoint (secret-token.txt)
# or the local admin dashboard (-Admin -> admin-token.txt).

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

$argsList = @("--base-dir", $Root, "new-token")
if ($Admin) { $argsList += "--admin" }
if ($Force) { $argsList += "--force" }
& $Bin @argsList
exit $LASTEXITCODE
