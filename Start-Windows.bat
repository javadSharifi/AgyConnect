@echo off
rem ===========================================================================
rem  AgyConnect - Windows 1-click starter
rem
rem  KEEP THIS FILE PURE ASCII -- no Persian / non-English / UTF-8 text here!
rem
rem  cmd.exe mis-reads a .bat that combines:
rem    1) LF-only line endings,
rem    2) "chcp 65001", and
rem    3) non-ASCII bytes.
rem  It then resumes reading in the middle of commands and prints errors like:
rem      'et' is not recognized as an internal or external command
rem      'NEQ' is not recognized as an internal or external command
rem      'cho' is not recognized as an internal or external command
rem
rem  All localized (Persian) messages are shown by core\install.ps1 instead,
rem  so they stay safe. Regression guard: core\test_batch_files.py
rem ===========================================================================
chcp 65001 >nul
setlocal EnableDelayedExpansion
cd /d "%~dp0"
set "AGY_KIT_DIR=%CD%"

set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS_EXE%" set "PS_EXE=powershell"

"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0core\install.ps1" -NoLaunch
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo Setup failed. See agy-kit.log in this folder for details.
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
set "GUI_MODE=0"
if "%~1"=="--gui" (
    set "GUI_MODE=1"
    set "TARGET=%LAUNCHER%"
    shift
)

set "PYEXE="
if exist "%PDIR%\python.path" (
    set /p PYEXE=<"%PDIR%\python.path"
    if defined PYEXE (
        "!PYEXE!" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,8) else 1)" >nul 2>nul
        if !ERRORLEVEL! NEQ 0 set "PYEXE="
    )
)
if not defined PYEXE (
    where py >nul 2>nul
    if !ERRORLEVEL! EQU 0 (
        for /f "delims=" %%P in ('py -3 -c "import sys; print(sys.executable if sys.version_info >= (3,8) else '')" 2^>nul') do set "PYEXE=%%P"
    )
)
if not defined PYEXE if exist "%LOCALAPPDATA%\Programs\Python\Launcher\py.exe" (
    for /f "delims=" %%P in ('"%LOCALAPPDATA%\Programs\Python\Launcher\py.exe" -3 -c "import sys; print(sys.executable if sys.version_info >= (3,8) else '')" 2^>nul') do set "PYEXE=%%P"
)
if not defined PYEXE (
    for /f "delims=" %%P in ('python -c "import sys; print(sys.executable if sys.version_info >= (3,8) else '')" 2^>nul') do set "PYEXE=%%P"
)
if not defined PYEXE (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*" "%ProgramFiles%\Python3*" "%LOCALAPPDATA%\Python\pythoncore-3*") do (
        if exist "%%D\python.exe" (
            "%%D\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,8) else 1)" >nul 2>nul
            if !ERRORLEVEL! EQU 0 set "PYEXE=%%D\python.exe"
        )
    )
)
if not defined PYEXE (
    echo Python 3.8+ could not be located after installation. Please reopen Start-Windows.bat.
    pause
    exit /b 1
)

if "%GUI_MODE%"=="1" (
    set "EXTRA_ARGS="
    :gui_arg_loop
    if "%~1"=="" goto :gui_arg_done
    set "EXTRA_ARGS=!EXTRA_ARGS! "%~1""
    shift
    goto :gui_arg_loop
    :gui_arg_done
    for %%F in ("%PYEXE%") do set "PYW=%%~dpFpythonw.exe"
    if not exist "!PYW!" set "PYW=%PYEXE%"
    start "" "!PYW!" "%TARGET%" !EXTRA_ARGS!
    exit /b 0
)

"%PYEXE%" "%TARGET%" %*
exit /b %ERRORLEVEL%
