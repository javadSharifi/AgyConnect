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
    param([string]$Level, [string]$EnMsg, [string]$FaMsg = "", [string]$Detail = "")
    $stamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $lines = @("[$stamp] [$Level] [install.ps1] $EnMsg")
    if ($FaMsg) { $lines += "  [FA] $FaMsg" }
    if ($Detail) { $lines += "  [DETAIL] $Detail" }
    $txt = ($lines -join [Environment]::NewLine) + [Environment]::NewLine
    foreach ($p in @($KitLog, $ProxyLog)) {
        try { Add-Content -Path $p -Value $txt -Encoding UTF8 } catch {}
    }
}

function Show-ErrorDialog {
    param([string]$Title, [string]$EnMsg, [string]$FaMsg = "", [string]$Detail = "")
    Write-KitLog -Level "ERROR" -EnMsg "$Title`: $EnMsg" -FaMsg $FaMsg -Detail $Detail
    Write-Host "`n[ERROR] $Title`n$EnMsg" -ForegroundColor Red
    if ($FaMsg) { Write-Host "[خطا] $FaMsg" -ForegroundColor Yellow }
    Write-Host "Log file / فایل لاگ: $KitLog`n" -ForegroundColor DarkGray
    $full = $EnMsg
    if ($FaMsg) { $full += "`n`n$FaMsg`n`nLog: $KitLog" }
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

function Find-RealPython {
    if (Get-Command py -ErrorAction SilentlyContinue) {
        try {
            $p = & py -3 -c "import sys; print(sys.executable if sys.version_info >= (3,8) else '')" 2>$null
            if ($p -and (Test-Path $p.Trim())) { return $p.Trim() }
        } catch {}
    }
    foreach ($cmdName in @("python3", "python")) {
        $cmds = Get-Command $cmdName -All -ErrorAction SilentlyContinue
        foreach ($c in $cmds) {
            if ($c.Source -and ($c.Source -notlike "*\WindowsApps\*")) {
                try {
                    $p = & $c.Source -c "import sys; print(sys.executable if sys.version_info >= (3,8) else '')" 2>$null
                    if ($p -and (Test-Path $p.Trim())) { return $p.Trim() }
                } catch {}
            }
        }
    }
    foreach ($base in @("$env:LOCALAPPDATA\Programs\Python", "$env:ProgramFiles\Python312", "$env:ProgramFiles\Python311")) {
        if ($base -and (Test-Path $base)) {
            $exes = Get-ChildItem -Path $base -Filter "python.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 3
            foreach ($ex in $exes) {
                try {
                    $p = & $ex.FullName -c "import sys; print(sys.executable if sys.version_info >= (3,8) else '')" 2>$null
                    if ($p -and (Test-Path $p.Trim())) { return $p.Trim() }
                } catch {}
            }
        }
    }
    return $null
}

$script:LastInstallErr = ""

function Install-PythonAuto {
    Write-Host "[*] Python 3.8+ not found. Attempting automatic installation..." -ForegroundColor Yellow
    Write-KitLog -Level "INFO" -EnMsg "Python 3.8+ missing; starting automatic installation." -FaMsg "پایتون نسخه ۳.۸+ پیدا نشد؛ شروع نصب خودکار."
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "[*] Installing Python 3.12 via winget..." -ForegroundColor Cyan
        try {
            & winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
            Refresh-EnvPath
            $p = Find-RealPython
            if ($p) { return $p }
            $script:LastInstallErr = "winget exited with code $LASTEXITCODE"
            Write-KitLog -Level "WARN" -EnMsg "winget Python install did not yield python.exe" -Detail $script:LastInstallErr
        } catch {
            $script:LastInstallErr = $_.Exception.Message
            Write-KitLog -Level "ERROR" -EnMsg "winget Python install threw exception" -Detail $script:LastInstallErr
        }
    }
    try {
        $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
        $url = "https://www.python.org/ftp/python/3.12.8/python-3.12.8-$arch.exe"
        $inst = Join-Path $env:TEMP "agy-python-3.12-$arch.exe"
        Write-Host "[*] Downloading official Python 3.12 installer ($arch)..." -ForegroundColor Cyan
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $inst -UseBasicParsing
        Write-Host "[*] Installing Python 3.12 for current user..." -ForegroundColor Cyan
        $proc = Start-Process -FilePath $inst -ArgumentList "/quiet", "InstallAllUsers=0", "PrependPath=1", "Include_test=0" -Wait -PassThru
        Remove-Item -Force -ErrorAction SilentlyContinue $inst
        Refresh-EnvPath
        if ($proc.ExitCode -eq 0) {
            return (Find-RealPython)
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
    $cmd = Get-Command openssl -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)) {
        if (-not $root) { continue }
        foreach ($rel in @(
            "Git\usr\bin\openssl.exe",
            "Git\mingw64\bin\openssl.exe",
            "OpenSSL-Win64\bin\openssl.exe",
            "OpenSSL-Win32\bin\openssl.exe",
            "Programs\Git\usr\bin\openssl.exe"
        )) {
            $cand = Join-Path $root $rel
            if (Test-Path $cand) { return $cand }
        }
    }
    return $null
}

function Install-OpenSSLAuto {
    Write-Host "[*] OpenSSL not found. Attempting automatic installation..." -ForegroundColor Yellow
    Write-KitLog -Level "INFO" -EnMsg "OpenSSL missing; starting automatic installation." -FaMsg "ابزار OpenSSL پیدا نشد؛ شروع نصب خودکار."
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        foreach ($pkg in @("ShiningLight.OpenSSL.Light", "Git.Git")) {
            Write-Host "[*] Installing $pkg via winget..." -ForegroundColor Cyan
            try {
                & winget install -e --id $pkg --accept-package-agreements --accept-source-agreements
                Refresh-EnvPath
                $found = Find-OpenSSL
                if ($found) { return $found }
            } catch {
                Write-KitLog -Level "WARN" -EnMsg "winget OpenSSL install failed ($pkg)" -Detail $_.Exception.Message
            }
        }
    }
    Write-KitLog -Level "WARN" -EnMsg "OpenSSL could not be installed automatically." -FaMsg "نصب خودکار OpenSSL کامل نشد."
    return $null
}

$PythonExe = Find-RealPython
if (-not $PythonExe) {
    $PythonExe = Install-PythonAuto
}
if (-not $PythonExe) {
    Show-ErrorDialog -Title "Python 3.8+ is required" `
        -EnMsg ("Automatic Python installation did not succeed.`n1. Open PowerShell and run: winget install Python.Python.3.12`n   (or download from https://www.python.org/downloads/ and check 'Add Python to PATH')`n2. Double-click Start-Windows.bat again.") `
        -FaMsg ("نصب خودکار پایتون ۳.۸+ کامل نشد (اتصال اینترنت یا دسترسی winget را بررسی کنید). پایتون را از python.org دانلود و هنگام نصب گزینه Add Python to PATH را تیک بزنید، سپس دوباره Start-Windows.bat را اجرا کنید.") `
        -Detail $script:LastInstallErr
    exit 1
}

if (-not (Find-OpenSSL)) {
    Install-OpenSSLAuto | Out-Null
}

$PyDir = Split-Path -Parent $PythonExe
$PythonwExe = Join-Path $PyDir "pythonw.exe"
if (-not (Test-Path $PythonwExe)) { $PythonwExe = $PythonExe }

$SrcProxy = Join-Path $ScriptDir "agy_proxy.py"
$SrcLauncher = Join-Path $ScriptDir "agy_launcher.py"
$SrcAgyCmd = Join-Path $ScriptDir "agy.cmd"

if (-not (Test-Path $SrcProxy) -or -not (Test-Path $SrcLauncher)) {
    Show-ErrorDialog -Title "Missing kit files" `
        -EnMsg ("agy_proxy.py or agy_launcher.py was not found next to install.ps1. Extract the entire AgyConnect zip folder first, then double-click Start-Windows.bat.") `
        -FaMsg ("فایل‌های اصلی برنامه در پوشه core پیدا نشدند. کل پوشه AgyConnect را کامل استخراج کرده و دوباره Start-Windows.bat را اجرا کنید.") `
        -Detail "ScriptDir=$ScriptDir"
    exit 1
}

New-Item -ItemType Directory -Force -Path $ProxyDir | Out-Null
Copy-Item -Force $SrcProxy (Join-Path $ProxyDir "agy_proxy.py")
Copy-Item -Force $SrcLauncher (Join-Path $ProxyDir "agy_launcher.py")
foreach ($extra in @("agy_accounts.py", "agy_panel.py", "agy_tui.py", "agy_checker.py", "agy_browser_region.py", "agy_version.py", "agy_vpn.py")) {
    $srcExtra = Join-Path $ScriptDir $extra
    if (Test-Path $srcExtra) {
        Copy-Item -Force $srcExtra (Join-Path $ProxyDir $extra)
    }
}

$SrcVendor = Join-Path $ScriptDir "vendor"
$DstVendor = Join-Path $ProxyDir "vendor"
if (Test-Path $SrcVendor) {
    if (Test-Path $DstVendor) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $DstVendor
    }
    Copy-Item -Recurse -Force $SrcVendor $DstVendor
}
$PanelPyExe = $PythonExe
if (Test-Path $SrcAgyCmd) {
    Copy-Item -Force $SrcAgyCmd (Join-Path $ProxyDir "agy.cmd")
}
$RootConfigs = Join-Path (Split-Path -Parent $ScriptDir) "configs.txt"
$DstConfigs = Join-Path $ProxyDir "configs.txt"
if ((Test-Path $RootConfigs) -and -not (Test-Path $DstConfigs)) {
    Copy-Item $RootConfigs $DstConfigs
}

# Find Antigravity.exe for shortcut icon if installed
$IconExe = $null
foreach ($cand in @(
    (Join-Path $env:LOCALAPPDATA "Programs\Antigravity\Antigravity.exe"),
    (Join-Path $env:LOCALAPPDATA "Antigravity\Antigravity.exe"),
    (Join-Path $env:ProgramFiles "Antigravity\Antigravity.exe")
)) {
    if ($cand -and (Test-Path $cand)) {
        $IconExe = $cand
        break
    }
}

$WshShell = New-Object -ComObject WScript.Shell
$DesktopDir = [Environment]::GetFolderPath("Desktop")
$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$LauncherPath = Join-Path $ProxyDir "agy_launcher.py"
$PanelPath = Join-Path $ProxyDir "agy_panel.py"

function New-AgyShortcut {
    param([string]$Path, [string]$Args, [string]$Desc, [string]$ExePath = $PythonwExe)
    $sc = $WshShell.CreateShortcut($Path)
    $sc.TargetPath = $ExePath
    $sc.Arguments = $Args
    $sc.WorkingDirectory = $ProxyDir
    $sc.Description = $Desc
    if ($IconExe) { $sc.IconLocation = "$IconExe,0" }
    $sc.Save()
}

if (Test-Path $DesktopDir) {
    New-AgyShortcut -Path (Join-Path $DesktopDir "AgyConnect.lnk") `
        -Args "`"$LauncherPath`"" `
        -Desc "Launch Antigravity through AgyConnect (1-click)"
    if (Test-Path $PanelPath) {
        New-AgyShortcut -Path (Join-Path $DesktopDir "AgyConnect Control Center.lnk") `
            -Args "`"$PanelPath`"" `
            -Desc "Open AgyConnect Terminal Control Center & Account Switcher" `
            -ExePath $PanelPyExe
    }
}

if (Test-Path $StartMenuDir) {
    New-AgyShortcut -Path (Join-Path $StartMenuDir "AgyConnect.lnk") `
        -Args "`"$LauncherPath`"" `
        -Desc "Launch Antigravity through AgyConnect (1-click)"
    if (Test-Path $PanelPath) {
        New-AgyShortcut -Path (Join-Path $StartMenuDir "AgyConnect Control Center.lnk") `
            -Args "`"$PanelPath`"" `
            -Desc "Open AgyConnect Terminal Control Center & Account Switcher" `
            -ExePath $PanelPyExe
    }
    New-AgyShortcut -Path (Join-Path $StartMenuDir "AgyConnect Diagnostics.lnk") `
        -Args "`"$LauncherPath`" --doctor" `
        -Desc "Check AgyConnect status and troubleshoot issues"
}

$StartupDir = [Environment]::GetFolderPath("Startup")
if (Test-Path $StartupDir) {
    New-AgyShortcut -Path (Join-Path $StartupDir "AgyConnect Auto-Attach.lnk") `
        -Args "`"$LauncherPath`" --watch" `
        -Desc "Background watcher that automatically attaches AgyConnect when Antigravity starts"
}

Write-Host "Installed 1-click shortcuts and background auto-attach watcher." -ForegroundColor Green

# Start background auto-attach watcher now (it also starts agy-proxy)
Start-Process -FilePath $PythonwExe -ArgumentList "`"$LauncherPath`" --watch" -WorkingDirectory $ProxyDir

if (-not $NoLaunch) {
    Start-Process -FilePath $PythonwExe -ArgumentList "`"$LauncherPath`"" -WorkingDirectory $ProxyDir
}
