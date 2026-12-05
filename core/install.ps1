param(
    [switch]$NoLaunch
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir
$ProxyDir = if ($env:AGY_PROXY_DIR) { $env:AGY_PROXY_DIR } else { Join-Path $env:USERPROFILE ".config\agy-proxy" }
New-Item -ItemType Directory -Force -Path $ProxyDir | Out-Null
$ProxyLog = Join-Path $ProxyDir "agy-kit.log"
$KitLog = Join-Path $RootDir "agy-kit.log"

function Write-KitLog {
    param([string]$Level, [string]$EnMsg, [string]$Detail = "")
    $stamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $lines = @("[$stamp] [$Level] [install.ps1] $EnMsg")
    if ($Detail) { $lines += "  [DETAIL] $Detail" }
    $txt = ($lines -join [Environment]::NewLine) + [Environment]::NewLine
    foreach ($p in @($KitLog, $ProxyLog)) {
        try { Add-Content -Path $p -Value $txt -Encoding UTF8 } catch {}
    }
}

function Show-ErrorDialog {
    param([string]$Title, [string]$EnMsg, [string]$Detail = "")
    Write-KitLog -Level "ERROR" -EnMsg "$Title`: $EnMsg" -Detail $Detail
    Write-Host "`n[ERROR] $Title`n$EnMsg" -ForegroundColor Red
    Write-Host "Log file: $KitLog`n" -ForegroundColor DarkGray
    $full = "$EnMsg`n`nLog: $KitLog"
    [System.Windows.Forms.MessageBox]::Show(
        $full,
        $Title,
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Error
    ) | Out-Null
}

function Refresh-EnvPath {
    $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $user = [Environment]::GetEnvironmentVariable("Path", "User")
    $env:Path = "$user;$machine"
}

function Convert-ToCrlf {
    # Batch files must keep CRLF line endings. A .cmd/.bat with LF-only
    # endings (e.g. after a ZIP download) is fragile and can make cmd.exe
    # mis-read commands, so normalize every copied batch file in place.
    param([string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return }
        $text = [System.IO.File]::ReadAllText($Path)
        $text = $text -replace "`r`n", "`n" -replace "`r", "`n" -replace "`n", "`r`n"
        [System.IO.File]::WriteAllText($Path, $text, (New-Object System.Text.UTF8Encoding($false)))
    } catch {
        Write-KitLog -Level "WARN" -EnMsg "Could not normalize line endings for $Path" -Detail $_.Exception.Message
    }
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    try {
        [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
    } catch {
        Write-KitLog -Level "WARN" -EnMsg "Could not write $Path" -Detail $_.Exception.Message
    }
}

function Get-CleanPathOutput {
    # Native tools (winget, py, python) can print banners or progress lines
    # before the value we asked for. Keep only the last non-empty line.
    param($Output)
    $lines = @(
        @($Output) | ForEach-Object { if ($null -ne $_) { "$($_)".Trim() } } | Where-Object { $_ }
    )
    if ($lines.Count -eq 0) { return "" }
    return [string]$lines[-1]
}

function Invoke-PythonProbe {
    param([string]$Exe, [string[]]$ExtraArgs = @())
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $Exe @ExtraArgs "-c" "import sys; print(sys.executable if sys.version_info >= (3,8) else '')" 2>$null
        if ($LASTEXITCODE -ne 0) { return "" }
        return (Get-CleanPathOutput $out)
    } catch {
        return ""
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

function Test-PythonExePath {
    param($Path, [switch]$AllowStore)
    if (-not $Path) { return $false }
    if ($Path -isnot [string]) { return $false }
    $Path = $Path.Trim()
    if (-not $Path) { return $false }
    # Microsoft Store stub / app-execution alias: not a real Python install.
    if (-not $AllowStore -and ($Path -like "*\WindowsApps\*")) { return $false }
    # Must be an absolute path (a bare "python.exe" has no parent folder).
    if (-not (Split-Path -Parent $Path)) { return $false }
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    try {
        if ((Get-Item -LiteralPath $Path).Length -le 0) { return $false }
    } catch {
        return $false
    }
    return $true
}

function Resolve-PythonExe {
    # A PowerShell function leaks any native-command stdout into its return
    # value. That turned $PythonExe into an array of winget log lines and
    # crashed on: Split-Path -Parent -> "" -> Join-Path -> empty string.
    # This picks the first array element that is a real, absolute python.exe.
    param($Value, [switch]$AllowStore)
    foreach ($candidate in @($Value)) {
        if ($candidate -isnot [string]) { continue }
        $candidate = $candidate.Trim()
        if (-not $candidate) { continue }
        if ($candidate -notmatch '(?i)python[0-9.]*\.exe$') { continue }
        if (Test-PythonExePath $candidate -AllowStore:$AllowStore) { return $candidate }
    }
    return $null
}

function Find-RealPython {
    param([switch]$AllowStore)
    foreach ($portableDir in @(
        (Join-Path $ProxyDir "python"),
        (Join-Path $ScriptDir "python"),
        (Join-Path $RootDir "python")
    )) {
        $portableExe = Join-Path $portableDir "python.exe"
        if (Test-Path -LiteralPath $portableExe) {
            $p = Invoke-PythonProbe -Exe $portableExe
            if (Test-PythonExePath $p -AllowStore:$AllowStore) { return $p }
        }
    }
    if (Get-Command py -ErrorAction SilentlyContinue) {
        $p = Invoke-PythonProbe -Exe "py" -ExtraArgs @("-3")
        if (Test-PythonExePath $p -AllowStore:$AllowStore) { return $p }
    }
    foreach ($cmdName in @("python3", "python")) {
        $cmds = Get-Command $cmdName -All -ErrorAction SilentlyContinue
        foreach ($c in $cmds) {
            if ($c.Source -and ($AllowStore -or ($c.Source -notlike "*\WindowsApps\*"))) {
                $p = Invoke-PythonProbe -Exe $c.Source
                if (Test-PythonExePath $p -AllowStore:$AllowStore) { return $p }
            }
        }
    }
    $candDirs = @()
    $sysDrive = if ($env:SystemDrive) { "$($env:SystemDrive)\" } else { "C:\" }
    foreach ($parent in @(
        "$env:LOCALAPPDATA\Programs\Python",
        "$env:LOCALAPPDATA\Programs",
        "$env:ProgramFiles",
        ${env:ProgramFiles(x86)},
        $sysDrive
    )) {
        if ($parent -and (Test-Path -LiteralPath $parent)) {
            $dirs = Get-ChildItem -Path $parent -Filter "Python3*" -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending
            foreach ($dir in $dirs) { $candDirs += $dir.FullName }
        }
    }
    $pyMgrBase = "$env:LOCALAPPDATA\Python"
    if (Test-Path -LiteralPath $pyMgrBase) {
        $dirs = Get-ChildItem -Path $pyMgrBase -Filter "pythoncore-3*" -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending
        foreach ($dir in $dirs) { $candDirs += $dir.FullName }
    }
    foreach ($dir in ($candDirs | Select-Object -Unique)) {
        $candExe = Join-Path $dir "python.exe"
        if (Test-Path -LiteralPath $candExe) {
            $p = Invoke-PythonProbe -Exe $candExe
            if (Test-PythonExePath $p -AllowStore:$AllowStore) { return $p }
        }
    }
    return $null
}

$script:LastInstallErr = ""

function Invoke-NativeInstall {
    param([string]$Exe, [string[]]$Args)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Exe @Args 2>&1 | Out-Host
        return $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

function Install-PortablePython {
    try {
        $rawArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
        if ($rawArch -eq "ARM64") {
            $archSuffix = "-arm64"
            $archLabel = "arm64"
        } elseif ([Environment]::Is64BitOperatingSystem -or $rawArch -eq "AMD64") {
            $archSuffix = "-amd64"
            $archLabel = "amd64"
        } else {
            $archSuffix = "-win32"
            $archLabel = "win32"
        }
        $pyVer = "3.12.8"
        $url = "https://www.python.org/ftp/python/$pyVer/python-$pyVer-embed$archSuffix.zip"
        $zipPath = Join-Path $env:TEMP "agy-python-$pyVer-embed-$archLabel.zip"
        $tmpDir = Join-Path $ProxyDir "python.tmp"
        $dstDir = Join-Path $ProxyDir "python"

        Write-Host "[*] Downloading portable Python $pyVer ($archLabel) -- no system install needed..." -ForegroundColor Cyan
        Write-KitLog -Level "INFO" -EnMsg "Downloading portable embeddable Python from $url"
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $zipPath -UseBasicParsing -TimeoutSec 120
        if (-not (Test-Path -LiteralPath $zipPath) -or ((Get-Item -LiteralPath $zipPath).Length -lt 1048576)) {
            throw "Downloaded portable Python zip is incomplete or empty."
        }

        if (Test-Path -LiteralPath $tmpDir) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir }
        New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
        Expand-Archive -LiteralPath $zipPath -DestinationPath $tmpDir -Force
        Remove-Item -Force -ErrorAction SilentlyContinue $zipPath

        # Enable standard site/sys.path behavior in embeddable ._pth file
        Get-ChildItem -Path $tmpDir -Filter "python*._pth" -ErrorAction SilentlyContinue | ForEach-Object {
            $pthText = [System.IO.File]::ReadAllText($_.FullName)
            $pthText = $pthText -replace '(?m)^#\s*import site\s*$', 'import site'
            [System.IO.File]::WriteAllText($_.FullName, $pthText, (New-Object System.Text.UTF8Encoding($false)))
        }

        $tmpExe = Join-Path $tmpDir "python.exe"
        if (-not (Test-Path -LiteralPath $tmpExe)) {
            throw "python.exe missing after extracting portable Python zip."
        }

        if (Test-Path -LiteralPath $dstDir) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $dstDir }
        Move-Item -LiteralPath $tmpDir -Destination $dstDir -Force

        $dstExe = Join-Path $dstDir "python.exe"
        $probed = Invoke-PythonProbe -Exe $dstExe
        if (Test-PythonExePath $probed) {
            Write-KitLog -Level "INFO" -EnMsg "Portable Python ready at $probed"
            return $probed
        }
    } catch {
        $script:LastInstallErr = $_.Exception.Message
        Write-KitLog -Level "WARN" -EnMsg "Portable Python setup failed; will try standard installer" -Detail $script:LastInstallErr
        $tmpDir = Join-Path $ProxyDir "python.tmp"
        if (Test-Path -LiteralPath $tmpDir) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir }
    }
    return $null
}

function Install-PythonAuto {
    Write-Host "[*] Python 3.8+ not found. Setting up portable Python (no system install required)..." -ForegroundColor Yellow
    Write-KitLog -Level "INFO" -EnMsg "Python 3.8+ missing; attempting portable Python setup."
    $portable = Resolve-PythonExe (Install-PortablePython)
    if ($portable) { return $portable }
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "[*] Installing Python 3.12 via winget..." -ForegroundColor Cyan
        try {
            $rc = Invoke-NativeInstall -Exe "winget" -Args @(
                "install", "-e", "--id", "Python.Python.3.12",
                "--accept-package-agreements", "--accept-source-agreements"
            )
            Refresh-EnvPath
            $p = Resolve-PythonExe (Find-RealPython)
            if ($p) { return $p }
            $script:LastInstallErr = "winget exited with code $rc"
            Write-KitLog -Level "WARN" -EnMsg "winget Python install did not yield python.exe" -Detail $script:LastInstallErr
        } catch {
            $script:LastInstallErr = $_.Exception.Message
            Write-KitLog -Level "ERROR" -EnMsg "winget Python install threw exception" -Detail $script:LastInstallErr
        }
    }
    try {
        $rawArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
        if ($rawArch -eq "ARM64") {
            $archSuffix = "-arm64"
            $archLabel = "arm64"
        } elseif ([Environment]::Is64BitOperatingSystem -or $rawArch -eq "AMD64") {
            $archSuffix = "-amd64"
            $archLabel = "amd64"
        } else {
            $archSuffix = ""
            $archLabel = "win32"
        }
        $url = "https://www.python.org/ftp/python/3.12.8/python-3.12.8$archSuffix.exe"
        $inst = Join-Path $env:TEMP "agy-python-3.12-$archLabel.exe"
        Write-Host "[*] Downloading official Python 3.12 installer ($archLabel)..." -ForegroundColor Cyan
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $inst -UseBasicParsing -TimeoutSec 120
        if (-not (Test-Path -LiteralPath $inst) -or ((Get-Item -LiteralPath $inst).Length -lt 1048576)) {
            throw "Downloaded Python installer is incomplete or empty."
        }
        Write-Host "[*] Installing Python 3.12 for current user..." -ForegroundColor Cyan
        $proc = Start-Process -FilePath $inst -ArgumentList "/quiet", "InstallAllUsers=0", "PrependPath=1", "Include_test=0" -Wait -PassThru
        Remove-Item -Force -ErrorAction SilentlyContinue $inst
        Refresh-EnvPath
        if ($proc.ExitCode -eq 0) {
            return (Resolve-PythonExe (Find-RealPython))
        }
        $script:LastInstallErr = "python.org installer exit code: $($proc.ExitCode)"
        Write-KitLog -Level "ERROR" -EnMsg "python.org installer failed" -Detail $script:LastInstallErr
    } catch {
        $script:LastInstallErr = $_.Exception.Message
        Write-KitLog -Level "ERROR" -EnMsg "python.org download/install threw exception" -Detail $script:LastInstallErr
    }
    return $null
}

function Find-OpenSSL {
    foreach ($bundledOssl in @(
        (Join-Path $ProxyDir "openssl\openssl.exe"),
        (Join-Path $ScriptDir "openssl\openssl.exe")
    )) {
        if (Test-Path -LiteralPath $bundledOssl) { return $bundledOssl }
    }
    $cmd = Get-Command openssl -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    $sysDrive = if ($env:SystemDrive) { "$($env:SystemDrive)\" } else { "C:\" }
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA, $sysDrive)) {
        if (-not $root) { continue }
        foreach ($rel in @(
            "Git\usr\bin\openssl.exe",
            "Git\mingw64\bin\openssl.exe",
            "OpenSSL-Win64\bin\openssl.exe",
            "OpenSSL-Win32\bin\openssl.exe",
            "Programs\Git\usr\bin\openssl.exe",
            "Programs\Git\mingw64\bin\openssl.exe",
            "Programs\OpenSSL-Win64\bin\openssl.exe",
            "FireDaemon OpenSSL 3\bin\openssl.exe"
        )) {
            $cand = Join-Path $root $rel
            if (Test-Path -LiteralPath $cand) { return $cand }
        }
    }
    return $null
}

function Install-OpenSSLAuto {
    Write-Host "[*] OpenSSL not found. Attempting automatic installation..." -ForegroundColor Yellow
    Write-KitLog -Level "INFO" -EnMsg "OpenSSL missing; starting automatic installation."
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        foreach ($pkg in @("ShiningLight.OpenSSL.Light", "Git.Git")) {
            Write-Host "[*] Installing $pkg via winget..." -ForegroundColor Cyan
            try {
                Invoke-NativeInstall -Exe "winget" -Args @(
                    "install", "-e", "--id", $pkg,
                    "--accept-package-agreements", "--accept-source-agreements"
                ) | Out-Null
                Refresh-EnvPath
                $found = Find-OpenSSL
                if ($found) { return $found }
            } catch {
                Write-KitLog -Level "WARN" -EnMsg "winget OpenSSL install failed ($pkg)" -Detail $_.Exception.Message
            }
        }
    }
    if (Get-Command choco -ErrorAction SilentlyContinue) {
        Write-Host "[*] Installing OpenSSL via Chocolatey..." -ForegroundColor Cyan
        try {
            Invoke-NativeInstall -Exe "choco" -Args @("install", "-y", "openssl.light") | Out-Null
            Refresh-EnvPath
            $found = Find-OpenSSL
            if ($found) { return $found }
        } catch {
            Write-KitLog -Level "WARN" -EnMsg "choco OpenSSL install failed" -Detail $_.Exception.Message
        }
    }
    Write-KitLog -Level "WARN" -EnMsg "OpenSSL could not be installed automatically."
    return $null
}

$PythonExe = Resolve-PythonExe (Find-RealPython)
if (-not $PythonExe) {
    $PythonExe = Resolve-PythonExe (Install-PythonAuto)
}
if (-not $PythonExe) {
    # Last-resort fallback: accept genuine Microsoft Store Python 3.8+ if present offline
    $PythonExe = Resolve-PythonExe (Find-RealPython -AllowStore) -AllowStore
}
if (-not $PythonExe) {
    Show-ErrorDialog -Title "Python 3.8+ is required" `
        -EnMsg ("Automatic Python installation did not succeed.`n1. Open PowerShell and run: winget install Python.Python.3.12`n   (or download from https://www.python.org/downloads/ and check 'Add Python to PATH')`n2. Double-click Start-Windows.bat again.") `
        -Detail $script:LastInstallErr
    exit 1
}

if (-not (Find-OpenSSL)) {
    $ossInstalled = Install-OpenSSLAuto
    if (-not $ossInstalled -and -not (Find-OpenSSL)) {
        Write-Host "[!] Warning: OpenSSL could not be installed automatically." -ForegroundColor Yellow
        Write-Host "    The proxy requires OpenSSL. Install via: winget install ShiningLight.OpenSSL.Light" -ForegroundColor Yellow
        Write-Host "    (or install Git for Windows from https://git-scm.com/download/win)" -ForegroundColor Yellow
    }
}

$SrcProxy = Join-Path $ScriptDir "agy_proxy.py"
$SrcLauncher = Join-Path $ScriptDir "agy_launcher.py"
$SrcAgyCmd = Join-Path $ScriptDir "agy.cmd"

if (-not (Test-Path -LiteralPath $SrcProxy) -or -not (Test-Path -LiteralPath $SrcLauncher)) {
    Show-ErrorDialog -Title "Missing kit files" `
        -EnMsg ("agy_proxy.py or agy_launcher.py was not found next to install.ps1. Extract the entire AgyConnect zip folder first, then double-click Start-Windows.bat.") `
        -Detail "ScriptDir=$ScriptDir"
    exit 1
}

New-Item -ItemType Directory -Force -Path $ProxyDir | Out-Null
$DstPortablePy = Join-Path $ProxyDir "python"
$DstPortableExe = Join-Path $DstPortablePy "python.exe"
if (-not (Test-Path -LiteralPath $DstPortableExe)) {
    foreach ($bundledPy in @((Join-Path $ScriptDir "python"), (Join-Path $RootDir "python"))) {
        $bundledExe = Join-Path $bundledPy "python.exe"
        if (Test-Path -LiteralPath $bundledExe) {
            Copy-Item -Path $bundledPy -Destination $DstPortablePy -Recurse -Force
            if (Test-Path -LiteralPath $DstPortableExe) {
                $PythonExe = $DstPortableExe
            }
            break
        }
    }
}
function Get-AgyVersion {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return "" }
    $m = Select-String -LiteralPath $Path -Pattern '^\s*VERSION\s*=\s*"([^"]+)"' | Select-Object -First 1
    if ($m -and $m.Matches.Count -gt 0) { return $m.Matches[0].Groups[1].Value }
    return ""
}

$CoreExtraFiles = @("agy_accounts.py", "agy_panel.py", "agy_tui.py", "agy_checker.py", "agy_browser_region.py", "agy_version.py", "agy_vpn.py")
$SrcVer = Get-AgyVersion -Path (Join-Path $ScriptDir "agy_version.py")
$DstVer = Get-AgyVersion -Path (Join-Path $ProxyDir "agy_version.py")
$AllCorePresent = (Test-Path -LiteralPath (Join-Path $ProxyDir "agy_proxy.py")) -and (Test-Path -LiteralPath (Join-Path $ProxyDir "agy_launcher.py"))
if ($AllCorePresent) {
    foreach ($extra in $CoreExtraFiles) {
        if ((Test-Path -LiteralPath (Join-Path $ScriptDir $extra)) -and -not (Test-Path -LiteralPath (Join-Path $ProxyDir $extra))) {
            $AllCorePresent = $false
            break
        }
    }
}
$VersionMatches = ($SrcVer -ne "" -and $SrcVer -eq $DstVer -and $AllCorePresent)

if (-not $VersionMatches) {
    Copy-Item -Force $SrcProxy (Join-Path $ProxyDir "agy_proxy.py")
    Copy-Item -Force $SrcLauncher (Join-Path $ProxyDir "agy_launcher.py")
    foreach ($extra in $CoreExtraFiles) {
        $srcExtra = Join-Path $ScriptDir $extra
        if (Test-Path -LiteralPath $srcExtra) {
            Copy-Item -Force $srcExtra (Join-Path $ProxyDir $extra)
        }
    }
}

$SrcVendor = Join-Path $ScriptDir "vendor"
$DstVendor = Join-Path $ProxyDir "vendor"
if ((Test-Path -LiteralPath $SrcVendor) -and (-not $VersionMatches -or -not (Test-Path -LiteralPath $DstVendor))) {
    if (Test-Path -LiteralPath $DstVendor) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $DstVendor
    }
    New-Item -ItemType Directory -Force -Path $DstVendor | Out-Null
    Copy-Item -Path (Join-Path $SrcVendor "*") -Destination $DstVendor -Recurse -Force
}

$SrcOpenSSL = Join-Path $ScriptDir "openssl"
$DstOpenSSL = Join-Path $ProxyDir "openssl"
if (Test-Path -LiteralPath (Join-Path $SrcOpenSSL "openssl.exe")) {
    if (Test-Path -LiteralPath $DstOpenSSL) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $DstOpenSSL
    }
    New-Item -ItemType Directory -Force -Path $DstOpenSSL | Out-Null
    Copy-Item -Path (Join-Path $SrcOpenSSL "*") -Destination $DstOpenSSL -Recurse -Force
}
$PyDir = Split-Path -Parent $PythonExe
$PythonwExe = Join-Path $PyDir "pythonw.exe"
if (-not (Test-Path -LiteralPath $PythonwExe)) { $PythonwExe = $PythonExe }
$PanelPyExe = $PythonExe
if (Test-Path -LiteralPath $SrcAgyCmd) {
    $DstAgyCmd = Join-Path $ProxyDir "agy.cmd"
    Copy-Item -Force $SrcAgyCmd $DstAgyCmd
    Convert-ToCrlf -Path $DstAgyCmd
}
$RootStarter = Join-Path $RootDir "Start-Windows.bat"
if (Test-Path -LiteralPath $RootStarter) {
    Convert-ToCrlf -Path $RootStarter
}

Write-Utf8NoBom -Path (Join-Path $ProxyDir "python.path") -Text $PythonExe
Write-Utf8NoBom -Path (Join-Path $ProxyDir "kit_dir.txt") -Text $RootDir

$RootConfigs = Join-Path $RootDir "configs.txt"
$DstConfigs = Join-Path $ProxyDir "configs.txt"
if ((Test-Path -LiteralPath $RootConfigs) -and -not (Test-Path -LiteralPath $DstConfigs)) {
    Copy-Item $RootConfigs $DstConfigs
}

# Find Antigravity.exe for shortcut icon if installed
$IconExe = $null
foreach ($cand in @(
    (Join-Path $env:LOCALAPPDATA "Programs\Antigravity\Antigravity.exe"),
    (Join-Path $env:LOCALAPPDATA "Antigravity\Antigravity.exe"),
    (Join-Path $env:ProgramFiles "Antigravity\Antigravity.exe")
)) {
    if ($cand -and (Test-Path -LiteralPath $cand)) {
        $IconExe = $cand
        break
    }
}

$WshShell = New-Object -ComObject WScript.Shell
$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$LauncherPath = Join-Path $ProxyDir "agy_launcher.py"
$PanelPath = Join-Path $ProxyDir "agy_panel.py"

function New-AgyShortcut {
    param([string]$Path, [string]$Args, [string]$Desc, [string]$ExePath = $PythonwExe, [int]$WindowStyle = 1)
    try {
        $sc = $WshShell.CreateShortcut($Path)
        $sc.TargetPath = $ExePath
        $sc.Arguments = $Args
        $sc.WorkingDirectory = $ProxyDir
        $sc.Description = $Desc
        $sc.WindowStyle = $WindowStyle
        if ($IconExe) { $sc.IconLocation = "$IconExe,0" }
        $sc.Save()
    } catch {
        Write-KitLog -Level "WARN" -EnMsg "Could not create shortcut $Path" -Detail $_.Exception.Message
    }
}

if ($StartMenuDir -and (Test-Path -LiteralPath $StartMenuDir)) {
    New-AgyShortcut -Path (Join-Path $StartMenuDir "AgyConnect.lnk") `
        -Args "`"$LauncherPath`"" `
        -Desc "Launch Antigravity through AgyConnect (1-click)"
    if (Test-Path -LiteralPath $PanelPath) {
        New-AgyShortcut -Path (Join-Path $StartMenuDir "AgyConnect Control Center.lnk") `
            -Args "`"$PanelPath`"" `
            -Desc "Open AgyConnect Terminal Control Center & Account Switcher" `
            -ExePath $PanelPyExe
    }
    New-AgyShortcut -Path (Join-Path $StartMenuDir "AgyConnect Diagnostics.lnk") `
        -Args "`"$LauncherPath`" --doctor" `
        -Desc "Check AgyConnect status and troubleshoot issues"
}

$BgWinStyle = if ($PythonwExe -eq $PythonExe) { 7 } else { 1 }
$StartupDir = [Environment]::GetFolderPath("Startup")
$StartupShortcut = if ($StartupDir) { Join-Path $StartupDir "AgyConnect Auto-Attach.lnk" } else { "" }
$StartupDisabled = ($StartupShortcut -ne "" -and (Test-Path -LiteralPath ($StartupShortcut + ".disabled")))
if ($StartupDir -and (Test-Path -LiteralPath $StartupDir) -and -not $StartupDisabled) {
    New-AgyShortcut -Path $StartupShortcut `
        -Args "`"$LauncherPath`" --watch" `
        -Desc "Background watcher that automatically attaches AgyConnect when Antigravity starts" `
        -WindowStyle $BgWinStyle
}

Write-Host "Installed 1-click shortcuts and background auto-attach watcher." -ForegroundColor Green

# Restart stale auto-attach watcher (if running from an older version) and start fresh unless disabled
$WatchPidFile = Join-Path $ProxyDir "watch.pid"
if (Test-Path -LiteralPath $WatchPidFile) {
    try {
        $oldWatchPid = (Get-Content -LiteralPath $WatchPidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
        if ($oldWatchPid -match '^\d+$') {
            Stop-Process -Id ([int]$oldWatchPid) -Force -ErrorAction SilentlyContinue
        }
        Remove-Item -Force -ErrorAction SilentlyContinue $WatchPidFile
    } catch {}
}
if (-not $StartupDisabled) {
    Start-Process -FilePath $PythonwExe -ArgumentList "`"$LauncherPath`" --watch" -WorkingDirectory $ProxyDir -WindowStyle Hidden
} else {
    Write-Host "Auto-attach watcher is disabled (.disabled marker present); keeping it disabled." -ForegroundColor Yellow
}
