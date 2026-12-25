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
    try {
        $Release = Invoke-RestMethod -Uri $ApiUrl -Headers @{
            Accept       = 'application/vnd.github+json'
            'User-Agent' = 'computer-use-mini-installer'
        }
        $Tag = $Release.tag_name
    } catch {
        if (Get-Command gh -ErrorAction SilentlyContinue) {
            $Tag = (& gh release view -R $Repo --json tagName -q '.tagName' 2>$null).Trim()
        }
    }
    if ([string]::IsNullOrWhiteSpace($Tag)) {
        throw "Failed to resolve latest release tag from $ApiUrl (set `$env:MINI_MCP_VERSION = 'v0.10.28' to pin a version)."
    }
} elseif (-not $Tag.StartsWith('v')) {
    $Tag = "v$Tag"
}

$Archive = 'computer-use-mini-windows-x86_64.zip'
$ExtArchive = 'computer-use-mini-chrome-extension.zip'
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("mini-mcpd-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $ExtArchivePath = Join-Path $TmpDir $ExtArchive
    $SumsPath = Join-Path $TmpDir 'SHA256SUMS.txt'
    $ExtractDir = Join-Path $TmpDir 'extract'

    Write-Host "Downloading mini-mcpd ($Tag)..."
    try {
        Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing
        try {
            Invoke-WebRequest -Uri "$BaseUrl/$ExtArchive" -OutFile $ExtArchivePath -UseBasicParsing
        } catch {
            # Extension archive is optional on older releases.
        }
    } catch {
        if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw }
        Write-Host 'Direct download failed; falling back to authenticated GitHub CLI (gh)...'
        & gh release download $Tag -R $Repo -D $TmpDir --clobber -p $Archive -p 'SHA256SUMS.txt' -p $ExtArchive
    }

    $Checksums = @{}
    foreach ($Line in (Get-Content -Path $SumsPath)) {
        if ($Line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            $Checksums[$Matches[2]] = $Matches[1].ToLowerInvariant()
        }
    }
    if (-not $Checksums.ContainsKey($Archive)) {
        throw "Checksum entry for $Archive not found in SHA256SUMS.txt."
    }

    Write-Host 'Verifying SHA256 checksum...'
    $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $Checksums[$Archive]) {
        throw "SHA256 mismatch for $Archive (expected $($Checksums[$Archive]), got $ActualHash)."
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force
    $BinSrc = Get-ChildItem -Path $ExtractDir -Filter $BinName -File -Recurse | Select-Object -First 1
    if (-not $BinSrc) {
        throw "$BinName not found inside $Archive."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestPath = Join-Path $InstallDir $BinName

    $RunningProcs = @(Get-Process -Name 'mini-mcpd' -ErrorAction SilentlyContinue)
    if ($RunningProcs.Count -gt 0) {
        Write-Host "Stopping running mini-mcpd process(es) before updating $DestPath..."
        foreach ($Proc in $RunningProcs) {
            try {
                Stop-Process -Id $Proc.Id -ErrorAction SilentlyContinue
            } catch {}
        }
        $Deadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $Deadline) {
            if (-not (Get-Process -Name 'mini-mcpd' -ErrorAction SilentlyContinue)) { break }
            Start-Sleep -Milliseconds 200
        }
        $RemainingProcs = @(Get-Process -Name 'mini-mcpd' -ErrorAction SilentlyContinue)
        if ($RemainingProcs.Count -gt 0) {
            foreach ($Proc in $RemainingProcs) {
                try {
                    Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
                } catch {}
            }
            Start-Sleep -Milliseconds 300
        }
    }

    Copy-Item -Path $BinSrc.FullName -Destination $DestPath -Force

    $NormalizedFullInstallDir = [System.IO.Path]::GetFullPath($InstallDir)
    $TrimmedInstallDir = $NormalizedFullInstallDir.TrimEnd('\', '/')
    if ((Split-Path -Path $TrimmedInstallDir -Leaf) -ieq 'bin') {
        $InstallRoot = Split-Path -Path $TrimmedInstallDir -Parent
    } else {
        $InstallRoot = $TrimmedInstallDir
    }
    if ((Test-Path $ExtArchivePath) -and $Checksums.ContainsKey($ExtArchive)) {
        $ActualExtHash = (Get-FileHash -Path $ExtArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualExtHash -ne $Checksums[$ExtArchive]) {
            throw "SHA256 mismatch for $ExtArchive (expected $($Checksums[$ExtArchive]), got $ActualExtHash)."
        }
        $ExtDest = Join-Path $InstallRoot 'extension'
        New-Item -ItemType Directory -Path $ExtDest -Force | Out-Null
        Expand-Archive -Path $ExtArchivePath -DestinationPath $ExtDest -Force
        Write-Host "Extracted Chrome extension to $ExtDest"
    }

    $CustomPort = $null
    if (-not [string]::IsNullOrWhiteSpace($env:MINI_MCP_PORT)) {
        $ParsedPort = 0
        if ([int]::TryParse($env:MINI_MCP_PORT.Trim(), [ref]$ParsedPort) -and $ParsedPort -ge 1 -and $ParsedPort -le 65535) {
            $CustomPort = [string]$ParsedPort
        } else {
            throw "Invalid MINI_MCP_PORT '$($env:MINI_MCP_PORT)': expected integer 1..65535."
        }
    }
    $VbsPortLine = if ($CustomPort) {
        "sh.Environment(`"Process`")(`"MINI_MCP_PORT`") = `"$CustomPort`"`r`n"
    } else {
        ""
    }

    if ($env:MINI_MCP_INSTALL_SERVICE -eq '1') {
        $VbsPath = Join-Path $InstallRoot 'launch-headless.vbs'
        $EscapedRoot = $InstallRoot.Replace('"', '""')
        $EscapedDest = $DestPath.Replace('"', '""')
        $EscapedBak = "$DestPath.bak".Replace('"', '""')
        $EscapedFlag = (Join-Path $InstallRoot 'disabled.flag').Replace('"', '""')
        $VbsBody = @"
On Error Resume Next
Set fso = CreateObject("Scripting.FileSystemObject")
If fso.FileExists("$EscapedFlag") Then WScript.Quit 0
Set wmi = GetObject("winmgmts:\\.\root\cimv2")
Set procs = wmi.ExecQuery("SELECT ProcessId FROM Win32_Process WHERE Name = 'mini-mcpd.exe'")
If procs.Count > 0 Then WScript.Quit 0
If (Not fso.FileExists("$EscapedDest")) And fso.FileExists("$EscapedBak") Then
    fso.CopyFile "$EscapedBak", "$EscapedDest", True
End If
Set sh = CreateObject("WScript.Shell")
${VbsPortLine}sh.CurrentDirectory = "$EscapedRoot"
sh.Run """$EscapedDest""", 0, False
"@
        Set-Content -Path $VbsPath -Value $VbsBody -Encoding Unicode
        $Action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "//B //NoLogo `"$VbsPath`"" -WorkingDirectory $InstallRoot
        $TriggerLogon = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
        $TriggerWatchdog = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
        $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName 'ComputerUseMiniMcp' -Action $Action -Trigger @($TriggerLogon, $TriggerWatchdog) -Settings $Settings -Description 'computer-use-mini (mini-mcpd) headless self-healing MCP server' -Force | Out-Null
        try {
            Start-ScheduledTask -TaskName 'ComputerUseMiniMcp'
        } catch {
            Write-Warning "Registered Scheduled Task 'ComputerUseMiniMcp' but could not start it immediately: $($_.Exception.Message)"
        }
        Write-Host "Registered headless self-healing Scheduled Task 'ComputerUseMiniMcp' (startup + 1-minute watchdog)."
    }

    # The GUI launcher starts the local service on demand, even without a logon task.
    try {
        $StartMenu = [Environment]::GetFolderPath('Programs')
        $ShortcutPath = Join-Path $StartMenu 'computer-use-mini.lnk'
        $LaunchPath = Join-Path $InstallRoot 'open-control-center.vbs'
        $EscapedDest = $DestPath.Replace('"', '""')
        $GuiLauncher = @"
Set sh = CreateObject("WScript.Shell")
${VbsPortLine}sh.Run """$EscapedDest"" --gui", 0, False
"@
        if (-not (Get-Item -LiteralPath $ShortcutPath -Force -ErrorAction SilentlyContinue)) {
            $Shell = New-Object -ComObject WScript.Shell
            Set-Content -LiteralPath $LaunchPath -Value $GuiLauncher -Encoding Unicode
            $Shortcut = $Shell.CreateShortcut($ShortcutPath)
            $Shortcut.TargetPath = Join-Path ([Environment]::SystemDirectory) 'wscript.exe'
            $Shortcut.Arguments = "//B //NoLogo `"$LaunchPath`""
            $Shortcut.WorkingDirectory = $InstallRoot
            $Shortcut.IconLocation = "$DestPath,0"
            $Shortcut.Description = 'Connect apps and manage access to this computer'
            $Shortcut.Save()

            # Remove only the exact shortcut written by the previous installer.
            try {
                $LegacyPath = Join-Path $StartMenu 'Computer Use Mini Control Center.url'
                $Legacy = Get-Item -LiteralPath $LegacyPath -Force -ErrorAction SilentlyContinue
                $LegacyContents = "[InternetShortcut]`r`nURL=http://127.0.0.1:8790/ui"
                if ($Legacy -is [System.IO.FileInfo] -and
                    -not ($Legacy.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and
                    [System.IO.File]::ReadAllText($LegacyPath).TrimEnd("`r", "`n") -ceq $LegacyContents) {
                    Remove-Item -LiteralPath $LegacyPath
                }
            } catch {
                Write-Warning 'The previous Start menu shortcut could not be removed.'
            }
        } elseif ($CustomPort -or (Test-Path -LiteralPath $LaunchPath)) {
            Set-Content -LiteralPath $LaunchPath -Value $GuiLauncher -Encoding Unicode
        }
        Write-Host 'Open computer-use-mini from the Start menu to set up your first agent.'
    } catch {
        Write-Warning 'Could not create a Start menu shortcut. Run mini-mcpd --gui to open the app.'
    }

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
    Write-Host '  1. Run: mini-mcpd --gui (or open computer-use-mini from the Start menu)'
    Write-Host '  2. Pick your AI app in the guide and copy your private link (and optionally set up Chrome).'
    Write-Host '  3. Optional: mini-mcpd --doctor   # check health anytime'
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
