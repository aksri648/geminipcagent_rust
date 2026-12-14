# =============================================================================
#  Gemini PC Agent - Verified Windows Installer / Updater (T-028)
#
#  Pins installation to a stable GitHub Release tag (or explicit -Tag),
#  verifies SHA256SUMS.txt before extracting, preserves existing config/tokens,
#  and backs up user state with automatic recovery on failure.
#
#  Optional parameters / env vars:
#      -Tag <vX.Y.Z>        (or $env:GPA_TAG; default: latest stable release)
#      -TargetDir <path>    (or $env:GPA_DIR; default: $HOME\Gemini-PC-Agent)
#      -SkipSetup           (skip running setup.ps1 after install/upgrade)
# =============================================================================

param(
    [string]$Tag = $(if ($env:GPA_TAG) { $env:GPA_TAG } else { "" }),
    [string]$TargetDir = $(if ($env:GPA_DIR) { $env:GPA_DIR } else { Join-Path $HOME "Gemini-PC-Agent" }),
    [string]$ApiBase = $(if ($env:GPA_API_BASE) { $env:GPA_API_BASE } else { "https://api.github.com/repos/aksri648/geminipcagent_rust" }),
    [string]$DownloadBase = $(if ($env:GPA_DOWNLOAD_BASE) { $env:GPA_DOWNLOAD_BASE } else { "https://github.com/aksri648/geminipcagent_rust/releases/download" }),
    [switch]$SkipSetup
)

$ErrorActionPreference = "Stop"
$TagRegex = '^v\d+\.\d+\.\d+(?:-(?:rc|alpha|beta)\.\d+)?$'

function Assert-SafeHttpUrl {
    param([string]$Url, [string]$AllowedBase)
    if ([string]::IsNullOrWhiteSpace($Url)) { throw "Empty URL rejected." }
    $uri = [System.Uri]$Url
    if ($uri.Scheme -ne "https" -and $uri.Host -notin @("127.0.0.1", "localhost")) {
        throw "Refusing non-HTTPS download URL: $Url"
    }
    if (-not $Url.StartsWith($AllowedBase.TrimEnd("/"), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "URL '$Url' does not match expected base '$AllowedBase'."
    }
}

function Resolve-StableReleaseTag {
    param([string]$ApiUrl)
    $releasesUrl = $ApiUrl.TrimEnd("/") + "/releases"
    Assert-SafeHttpUrl -Url $releasesUrl -AllowedBase $ApiUrl
    $headers = @{ "Accept" = "application/vnd.github+json"; "User-Agent" = "gemini-pc-agent-installer" }
    $resp = Invoke-RestMethod -Uri $releasesUrl -Headers $headers -UseBasicParsing
    if ($resp -isnot [System.Array]) { $resp = @($resp) }
    foreach ($rel in $resp) {
        if ($rel.draft -eq $true -or $rel.prerelease -eq $true) { continue }
        $t = [string]$rel.tag_name
        if ($t -match '^v\d+\.\d+\.\d+$') {
            return $t
        }
    }
    throw "No stable GitHub release found at $releasesUrl."
}

function Verify-ExplicitReleaseTag {
    param([string]$ApiUrl, [string]$RequestedTag)
    if ($RequestedTag -notmatch $TagRegex) {
        throw "Invalid release tag format '$RequestedTag' (expected vX.Y.Z)."
    }
    $tagUrl = $ApiUrl.TrimEnd("/") + "/releases/tags/" + $RequestedTag
    Assert-SafeHttpUrl -Url $tagUrl -AllowedBase $ApiUrl
    $headers = @{ "Accept" = "application/vnd.github+json"; "User-Agent" = "gemini-pc-agent-installer" }
    $rel = Invoke-RestMethod -Uri $tagUrl -Headers $headers -UseBasicParsing
    if ($rel.draft -eq $true) { throw "Release '$RequestedTag' is a draft and cannot be installed." }
    if ([string]$rel.tag_name -ne $RequestedTag) {
        throw "Release metadata tag_name '$($rel.tag_name)' does not match requested tag '$RequestedTag'."
    }
    return $RequestedTag
}

function Download-Atomic {
    param([string]$Url, [string]$DestPath, [string]$AllowedBase)
    Assert-SafeHttpUrl -Url $Url -AllowedBase $AllowedBase
    $part = "$DestPath.part"
    if (Test-Path $part) { Remove-Item -Force $part }
    Invoke-WebRequest -Uri $Url -OutFile $part -UseBasicParsing
    if (-not (Test-Path $part) -or (Get-Item $part).Length -le 0) {
        throw "Downloaded file is empty or incomplete: $Url"
    }
    Move-Item -Force $part $DestPath
}

function Parse-AndVerifySha256 {
    param([string]$ManifestPath, [string]$FilePath, [string]$ExpectedFilename)
    if ($ExpectedFilename -match '[/\\]' -or $ExpectedFilename -match '\.\.') {
        throw "Unsafe filename rejected: $ExpectedFilename"
    }
    if (-not (Test-Path $ManifestPath)) { throw "Missing SHA256SUMS.txt manifest." }
    $lines = Get-Content -Path $ManifestPath -Encoding UTF8 | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $seen = @{}
    foreach ($line in $lines) {
        if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?([^\s/\\]+)$') {
            throw "Malformed SHA256SUMS.txt entry: $line"
        }
        $digest = $Matches[1].ToLowerInvariant()
        $fname  = $Matches[2]
        if ($fname -eq "SHA256SUMS.txt") {
            throw "Invalid manifest: SHA256SUMS.txt must not reference itself."
        }
        if ($seen.ContainsKey($fname)) {
            throw "Duplicate filename entry in SHA256SUMS.txt: $fname"
        }
        $seen[$fname] = $digest
    }
    if (-not $seen.ContainsKey($ExpectedFilename)) {
        throw "Expected asset '$ExpectedFilename' missing from SHA256SUMS.txt."
    }
    $expectedHash = $seen[$ExpectedFilename]
    $actualHash = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 checksum mismatch for '$ExpectedFilename': expected $expectedHash, got $actualHash"
    }
    return $actualHash
}

Write-Output "=== Gemini PC Agent Verified Installer (Windows) ==="

if ([string]::IsNullOrWhiteSpace($Tag)) {
    $Tag = Resolve-StableReleaseTag -ApiUrl $ApiBase
} else {
    $Tag = Verify-ExplicitReleaseTag -ApiUrl $ApiBase -RequestedTag $Tag
}

$ArchiveName = "gemini-pc-agent-$Tag.zip"
$ReleaseUrlBase = $DownloadBase.TrimEnd("/") + "/$Tag"

Write-Output "Target version : $Tag"
Write-Output "Target folder  : $TargetDir"

$UserDataFiles = @(
    "config.json", "secret-token.txt", "admin-token.txt", "admin-totp.txt",
    "memory.md", "AGENT_RULES.md", "prompts.json", "tasks.json", "profiles.json", "mcp_servers.json"
)

$tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("gpa_install_" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null

$backupDir = $null
try {
    $sumsPath = Join-Path $tmpRoot "SHA256SUMS.txt"
    $zipPath  = Join-Path $tmpRoot $ArchiveName

    Write-Output "[1/4] Downloading SHA256SUMS.txt and $ArchiveName from release $Tag..."
    Download-Atomic -Url "$ReleaseUrlBase/SHA256SUMS.txt" -DestPath $sumsPath -AllowedBase $ReleaseUrlBase
    Download-Atomic -Url "$ReleaseUrlBase/$ArchiveName" -DestPath $zipPath -AllowedBase $ReleaseUrlBase

    Write-Output "[2/4] Verifying SHA-256 checksum..."
    $verifiedHash = Parse-AndVerifySha256 -ManifestPath $sumsPath -FilePath $zipPath -ExpectedFilename $ArchiveName
    Write-Output "      Verified $ArchiveName ($verifiedHash)"

    Write-Output "[3/4] Extracting verified release archive..."
    $extractRoot = Join-Path $tmpRoot "extract"
    New-Item -ItemType Directory -Force -Path $extractRoot | Out-Null
    Expand-Archive -Path $zipPath -DestinationPath $extractRoot -Force
    $srcDir = Get-ChildItem -Path $extractRoot -Directory | Select-Object -First 1
    if (-not $srcDir) { throw "Extracted archive did not contain a root directory." }

    if (Test-Path $TargetDir) {
        $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
        $backupDir = Join-Path $TargetDir (".upgrade_backup_$stamp")
        New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
        foreach ($uf in $UserDataFiles) {
            $p = Join-Path $TargetDir $uf
            if (Test-Path $p) {
                Copy-Item -Path $p -Destination (Join-Path $backupDir $uf) -Force
            }
        }
        Write-Output "      Backed up existing user config/tokens to $backupDir"
        try {
            Get-ChildItem -Path $srcDir.FullName -Force | ForEach-Object {
                if ($UserDataFiles -contains $_.Name -and (Test-Path (Join-Path $TargetDir $_.Name))) {
                    return
                }
                Copy-Item -Path $_.FullName -Destination (Join-Path $TargetDir $_.Name) -Recurse -Force
            }
        } catch {
            Write-Warning "Upgrade failed; restoring user files from backup..."
            foreach ($uf in $UserDataFiles) {
                $bp = Join-Path $backupDir $uf
                if (Test-Path $bp) { Copy-Item -Path $bp -Destination (Join-Path $TargetDir $uf) -Force }
            }
            throw
        }
    } else {
        $parent = Split-Path -Parent $TargetDir
        if ($parent -and (-not (Test-Path $parent))) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
        Move-Item -Path $srcDir.FullName -Destination $TargetDir
    }
} finally {
    Remove-Item -Path $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}

if (-not $SkipSetup) {
    Write-Output "[4/4] Running setup.ps1..."
    $setupScript = Join-Path $TargetDir "setup.ps1"
    if (-not (Test-Path $setupScript)) {
        throw "setup.ps1 not found in $TargetDir"
    }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $setupScript
} else {
    Write-Output "[4/4] Setup skipped (-SkipSetup)."
}
