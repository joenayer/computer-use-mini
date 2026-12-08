#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # Ignore on PowerShell 7+ where TLS 1.2/1.3 is negotiated by default.
}

$Repo = 'joenayer/computer-use-mini'
$BinName = 'mini-mcpd.exe'

$Arch = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) {
    $Arch = $env:PROCESSOR_ARCHITEW6432
}
if ($Arch -notin @('AMD64', 'X64')) {
    Write-Error "Unsupported architecture '$Arch' (prebuilt Windows binaries target x86_64). Build from source with: cargo install --path ."
    exit 1
}

$InstallDir = if ($env:MINI_MCP_INSTALL_DIR) {
    $env:MINI_MCP_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA 'computer-use-mini\bin'
}

$Tag = $env:MINI_MCP_VERSION
if ([string]::IsNullOrWhiteSpace($Tag) -or $Tag -eq 'latest') {
    $ApiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    $Release = Invoke-RestMethod -Uri $ApiUrl -Headers @{
        Accept       = 'application/vnd.github+json'
        'User-Agent' = 'computer-use-mini-installer'
    }
    $Tag = $Release.tag_name
    if ([string]::IsNullOrWhiteSpace($Tag)) {
        throw "Failed to resolve latest release tag from $ApiUrl (set `$env:MINI_MCP_VERSION = 'v0.6.0' to pin a version)."
    }
} elseif (-not $Tag.StartsWith('v')) {
    $Tag = "v$Tag"
}

$Archive = "mini-mcpd-$Tag-windows-x86_64.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("mini-mcpd-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir 'SHA256SUMS.txt'
    $ExtractDir = Join-Path $TmpDir 'extract'

    Write-Host "Downloading mini-mcpd ($Tag)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $ExpectedHash = $null
    foreach ($Line in (Get-Content -Path $SumsPath)) {
        if ($Line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $Archive) {
                $ExpectedHash = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $ExpectedHash) {
        throw "Checksum entry for $Archive not found in SHA256SUMS.txt."
    }

    Write-Host 'Verifying SHA256 checksum...'
    $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA256 mismatch for $Archive (expected $ExpectedHash, got $ActualHash)."
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force
    $BinSrc = Get-ChildItem -Path $ExtractDir -Filter $BinName -File -Recurse | Select-Object -First 1
    if (-not $BinSrc) {
        throw "$BinName not found inside $Archive."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestPath = Join-Path $InstallDir $BinName
    Copy-Item -Path $BinSrc.FullName -Destination $DestPath -Force

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $PathEntries = @()
    if ($UserPath) {
        $PathEntries = $UserPath -split ';' | Where-Object { $_ -ne '' }
    }
    $NormalizedInstall = $InstallDir.TrimEnd('\')
    $HasEntry = $false
    foreach ($Entry in $PathEntries) {
        if ($Entry.TrimEnd('\').Equals($NormalizedInstall, [System.StringComparison]::OrdinalIgnoreCase)) {
            $HasEntry = $true
            break
        }
    }
    if (-not $HasEntry) {
        $NewUserPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your user PATH."
    }

    Write-Host "Installed $Tag to $DestPath"
    Write-Host ''
    Write-Host 'Next steps:'
    Write-Host '  mini-mcpd --doctor'
    Write-Host '  mini-mcpd --mcp-config --client claude|cursor|vscode|gemini'
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
