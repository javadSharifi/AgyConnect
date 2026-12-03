@echo off
setlocal EnableDelayedExpansion
set "PROXY_DIR=%AGY_PROXY_DIR%"
if "%PROXY_DIR%"=="" set "PROXY_DIR=%USERPROFILE%\.config\agy-proxy"
set "PROXY_PORT=%AGY_PROXY_PORT%"
if "%PROXY_PORT%"=="" set "PROXY_PORT=8899"
set "REAL=%AGY_REAL%"
if "%REAL%"=="" set "REAL=%USERPROFILE%\.local\bin\agy.real.exe"

if not exist "%REAL%" (
    echo agy: real binary not found at "%REAL%" >&2
    exit /b 1
)

set "LAUNCHER_SCRIPT=%PROXY_DIR%\agy_launcher.py"
if not exist "%LAUNCHER_SCRIPT%" set "LAUNCHER_SCRIPT=%~dp0agy_launcher.py"
if not exist "%LAUNCHER_SCRIPT%" (
    echo agy: agy_launcher.py not found in "%PROXY_DIR%" or "%~dp0" >&2
    exit /b 1
)

set "PYEXE="
if exist "%PROXY_DIR%\python.path" (
    set /p PYEXE=<"%PROXY_DIR%\python.path"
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
    echo agy: Python 3.8+ not found. Re-run Start-Windows.bat. >&2
    exit /b 1
)

set "ACTIVE_PORT="
for /f "usebackq delims=" %%P in (`call "%PYEXE%" "%LAUNCHER_SCRIPT%" --port %PROXY_PORT% --ensure-proxy`) do set "ACTIVE_PORT=%%P"

if "%ACTIVE_PORT%"=="" (
    echo agy: failed to start agy-proxy on 127.0.0.1:%PROXY_PORT% >&2
    exit /b 1
)

set "CA_ONLY=%PROXY_DIR%\ca\ca.pem"
set "CA_BUNDLE=%PROXY_DIR%\ca\ca-bundle.pem"
if exist "%CA_BUNDLE%" (
    set "SSL_CERT_FILE=%CA_BUNDLE%"
) else (
    set "SSL_CERT_FILE=%CA_ONLY%"
)
if exist "%CA_ONLY%" set "NODE_EXTRA_CA_CERTS=%CA_ONLY%"
set "HTTPS_PROXY=http://127.0.0.1:%ACTIVE_PORT%"
set "https_proxy=%HTTPS_PROXY%"
set "HTTP_PROXY=http://127.0.0.1:%ACTIVE_PORT%"
set "http_proxy=%HTTP_PROXY%"

"%REAL%" %*
