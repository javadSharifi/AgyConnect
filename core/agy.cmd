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

set "PROXY_SCRIPT=%PROXY_DIR%\agy_proxy.py"
if not exist "%PROXY_SCRIPT%" set "PROXY_SCRIPT=%~dp0agy_proxy.py"

for /f "usebackq delims=" %%P in (`python -c "import os,socket,subprocess,sys,time; host='127.0.0.1'; def_port=int(sys.argv[1]); pdir=sys.argv[2]; script=sys.argv[3]; pf=os.path.join(pdir,'proxy.port'); healthy=lambda p: (lambda s: (s.settimeout(0.8), s.sendall(b'GET /_agy_proxy_health HTTP/1.1\r\nHost: localhost\r\n\r\n'), b'X-Agy-Proxy: 1' in s.recv(1024))[2])(socket.create_connection((host,p),0.8)); check=lambda: next((p for p in ([int(open(pf).read().strip())] if os.path.isfile(pf) and open(pf).read().strip().isdigit() else [])+[def_port] if (lambda x: (healthy(x) if True else False)) (p)), None); port=None;
try:
    for p in ([int(open(pf).read().strip())] if os.path.isfile(pf) and open(pf).read().strip().isdigit() else [])+[def_port]:
        try:
            if healthy(p): port=p; break
        except Exception: pass
    if port is None:
        os.makedirs(pdir, exist_ok=True)
        flags = getattr(subprocess,'DETACHED_PROCESS',0)|getattr(subprocess,'CREATE_NEW_PROCESS_GROUP',0)|getattr(subprocess,'CREATE_NO_WINDOW',0)
        subprocess.Popen([sys.executable, script, '--port', str(def_port)], creationflags=flags, stdin=subprocess.DEVNULL, stdout=open(os.path.join(pdir,'startup.err'),'w'), stderr=subprocess.STDOUT, close_fds=True)
        dl=time.monotonic()+5.0
        while time.monotonic()<dl and port is None:
            for p in ([int(open(pf).read().strip())] if os.path.isfile(pf) and open(pf).read().strip().isdigit() else [])+[def_port]:
                try:
                    if healthy(p): port=p; break
                except Exception: pass
            if port is None: time.sleep(0.15)
    if port is not None: print(port)
except Exception:
    pass" "%PROXY_PORT%" "%PROXY_DIR%" "%PROXY_SCRIPT%"`) do set "ACTIVE_PORT=%%P"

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
