@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion
cd /d "%~dp0"
set "AGY_KIT_DIR=%CD%"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0core\install.ps1" -NoLaunch
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo Setup failed / نصب با خطا مواجه شد. Check agy-kit.log for details.
    pause
    exit /b 1
)

if defined AGY_PROXY_DIR (
    set "PDIR=%AGY_PROXY_DIR%"
) else (
    set "PDIR=%USERPROFILE%\.config\agy-proxy"
)

set "PANEL=%PDIR%\agy_panel.py"
set "LAUNCHER=%PDIR%\agy_launcher.py"
if not exist "%PANEL%" set "PANEL=%~dp0core\agy_panel.py"
if not exist "%LAUNCHER%" set "LAUNCHER=%~dp0core\agy_launcher.py"

set "TARGET=%PANEL%"
if "%~1"=="--gui" (
    shift
    set "TARGET=%LAUNCHER%"
)

set "PYEXE="
where py >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    for /f "delims=" %%P in ('py -3 -c "import sys; print(sys.executable if sys.version_info >= (3,8) else '')" 2^>nul') do set "PYEXE=%%P"
)
if not defined PYEXE (
    for /f "delims=" %%P in ('python -c "import sys; print(sys.executable if sys.version_info >= (3,8) else '')" 2^>nul') do set "PYEXE=%%P"
)
if not defined PYEXE (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
        if exist "%%D\python.exe" set "PYEXE=%%D\python.exe"
    )
)
if not defined PYEXE (
    echo Python 3.8+ could not be located after installation. Please reopen Start-Windows.bat.
    pause
    exit /b 1
)

if "%TARGET%"=="%LAUNCHER%" (
    for %%F in ("%PYEXE%") do set "PYW=%%~dpFpythonw.exe"
    if not exist "!PYW!" set "PYW=%PYEXE%"
    start "" "!PYW!" "%TARGET%" %*
    exit /b 0
)

"%PYEXE%" "%TARGET%" %*
exit /b %ERRORLEVEL%
