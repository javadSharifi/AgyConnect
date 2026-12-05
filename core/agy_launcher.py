#!/usr/bin/env python3
"""
Cross-platform 1-click launcher and self-diagnostic tool for AgyConnect.

Works on macOS, Linux, and Windows using only the Python standard library:
1. Runs preflight checks (OpenSSL, proxy script, upstream proxy, port, CA).
2. Starts agy_proxy.py in the background if not already healthy.
3. Locates the Antigravity desktop app and launches it with proxy + CA env vars.
4. On any error (or when run with --doctor), explains the exact problem and
   actionable OS-specific solutions via native dialog + HTML diagnostic card.
"""
import argparse
import atexit
import concurrent.futures
import dataclasses
import datetime
import html
import ipaddress
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
import webbrowser
from pathlib import Path


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8899
FALLBACK_PORTS = tuple(range(8900, 8910))
MAC_BUNDLE_ID = "com.google.antigravity"


@dataclasses.dataclass
class DiagnosticIssue:
    """Structured problem + actionable OS-specific solution for the user."""
    code: str
    title_en: str
    title_fa: str = ""
    problem_en: str = ""
    problem_fa: str = ""
    solutions_en: list = dataclasses.field(default_factory=list)
    solutions_fa: list = dataclasses.field(default_factory=list)
    details: str = ""
    commands: list = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class CheckResult:
    """Single preflight/health check outcome."""
    name: str
    ok: bool
    summary: str
    issue: DiagnosticIssue = None


def _proxy_dir():
    return os.environ.get("AGY_PROXY_DIR") or os.path.expanduser("~/.config/agy-proxy")


def _script_dir():
    return os.path.dirname(os.path.abspath(__file__))


def _subprocess_flags():
    if sys.platform == "win32" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def _detached_flags():
    if sys.platform == "win32":
        flags = 0
        for name in ("DETACHED_PROCESS", "CREATE_NEW_PROCESS_GROUP", "CREATE_NO_WINDOW"):
            flags |= getattr(subprocess, name, 0)
        return {"creationflags": flags, "close_fds": True}
    return {"start_new_session": True, "close_fds": True}


def find_proxy_script(proxy_dir=None):
    """Locate agy_proxy.py in the proxy dir or beside this launcher."""
    pdir = proxy_dir or _proxy_dir()
    candidates = [
        os.path.join(_script_dir(), "agy_proxy.py"),
        os.path.join(pdir, "agy_proxy.py"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def find_openssl():
    """Locate openssl executable across macOS, Linux, and Windows."""
    found = shutil.which("openssl")
    if found:
        return found
    if sys.platform == "win32":
        candidates = [
            os.path.join(_script_dir(), "openssl", "openssl.exe"),
            os.path.join(_proxy_dir(), "openssl", "openssl.exe"),
        ]
        for env_var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "SystemDrive"):
            root = os.environ.get(env_var)
            if not root:
                continue
            if env_var == "SystemDrive" and not root.endswith("\\"):
                root = root + "\\"
            candidates.extend([
                os.path.join(root, "Git", "usr", "bin", "openssl.exe"),
                os.path.join(root, "Git", "mingw64", "bin", "openssl.exe"),
                os.path.join(root, "OpenSSL-Win64", "bin", "openssl.exe"),
                os.path.join(root, "OpenSSL-Win32", "bin", "openssl.exe"),
                os.path.join(root, "Programs", "Git", "usr", "bin", "openssl.exe"),
                os.path.join(root, "Programs", "Git", "mingw64", "bin", "openssl.exe"),
                os.path.join(root, "Programs", "OpenSSL-Win64", "bin", "openssl.exe"),
                os.path.join(root, "FireDaemon OpenSSL 3", "bin", "openssl.exe"),
            ])
        for path in candidates:
            if os.path.isfile(path):
                return path
    return None


def is_proxy_healthy(port, host=DEFAULT_HOST, timeout=0.25):
    """Return True if agy-proxy responds cleanly on /_agy_proxy_health."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"GET /_agy_proxy_health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            resp = b""
            while b"\r\n\r\n" not in resp and len(resp) < 4096:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                resp += chunk
            return b"200 OK" in resp and b"X-Agy-Proxy: 1" in resp
    except OSError:
        return False


def is_port_in_use(port, host=DEFAULT_HOST, timeout=0.2):
    """Return True if anything is accepting TCP connections on host:port."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def read_port_file(proxy_dir=None):
    pdir = proxy_dir or _proxy_dir()
    port_file = os.path.join(pdir, "proxy.port")
    if not os.path.isfile(port_file):
        return None
    try:
        with open(port_file, encoding="utf-8") as f:
            raw = f.read().strip()
        if raw.isdigit():
            p = int(raw)
            if 1 <= p <= 65535:
                return p
    except OSError:
        pass
    return None


def find_healthy_port(preferred_port=DEFAULT_PORT, proxy_dir=None, check_fallbacks=True):
    """Find a running healthy agy-proxy port, checking port file first."""
    primary = []
    pf_port = read_port_file(proxy_dir)
    if pf_port is not None:
        primary.append(pf_port)
    if preferred_port not in primary:
        primary.append(preferred_port)
    for port in primary:
        if is_proxy_healthy(port):
            return port
    if not check_fallbacks:
        return None
    fallbacks = [p for p in FALLBACK_PORTS if p not in primary]
    if not fallbacks:
        return None
    # Probe fallback ports concurrently so closed Windows loopback ports don't
    # serialize into an ~8-second wait.
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(fallbacks)) as ex:
        results = list(ex.map(is_proxy_healthy, fallbacks))
    for port, ok in zip(fallbacks, results):
        if ok:
            return port
    return None


def _tail_file(path, max_lines=12):
    if not path or not os.path.isfile(path):
        return ""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        return "\n".join(lines[-max_lines:]).strip()
    except OSError:
        return ""


def _parse_upstream_url(raw):
    s = (raw or "").strip()
    if not s:
        return None
    norm = s if "://" in s else f"http://{s}"
    u = urllib.parse.urlsplit(norm)
    scheme = (u.scheme or "").lower()
    if scheme not in ("http", "https", "socks5", "socks5h") or not u.hostname:
        raise ValueError(f"Invalid upstream proxy URL: {raw!r}")
    if scheme == "https":
        port = u.port or 443
    elif scheme in ("socks5", "socks5h"):
        port = u.port or 1080
    else:
        port = u.port or 80
    return u.hostname, port, norm


def _is_loopback_host(host):
    h = (host or "").strip("[]").lower()
    if h in ("localhost", "0.0.0.0", "::"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _builtin_vpn_upstream_check(proxy_dir):
    """Return CheckResult if Built-in VPN is enabled in `proxy_dir`, else None."""
    maint_raw = (os.environ.get("AGY_VPN_MAINTENANCE") or "0").strip().lower()
    if maint_raw not in ("0", "false", "off", "no", "disabled"):
        return None
    pdir = proxy_dir or _proxy_dir()
    state_path = os.path.join(pdir, "vpn_state.json")
    if not os.path.isfile(state_path):
        return None
    try:
        with open(state_path, encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(state, dict) or not state.get("enabled"):
        return None
    servers = state.get("servers") or []
    if not servers:
        return CheckResult("upstream", True, "Built-in VPN enabled (no servers saved yet)")
    idx = int(state.get("active_index") or 0)
    if not (0 <= idx < len(servers)):
        idx = 0
    srv = servers[idx]
    name = srv.get("name") or f"Server #{idx + 1}"
    cc = srv.get("country_code") or "?"
    spd = srv.get("speed_kbps") or 0
    spd_txt = f" ({spd / 1000.0:.1f} Mbps)" if spd >= 1000 else (f" ({int(spd)} kbps)" if spd > 0 else "")

    runtime_path = os.path.join(pdir, "vpn_runtime.json")
    rt_status = "ready"
    if os.path.isfile(runtime_path):
        try:
            with open(runtime_path, encoding="utf-8") as f:
                rt = json.load(f)
            if isinstance(rt, dict) and rt.get("status"):
                rt_status = rt["status"]
        except (OSError, ValueError):
            pass
    return CheckResult(
        "upstream",
        True,
        f"Built-in VPN [{rt_status}]: {name} ({cc}){spd_txt} — {len(servers)} in pool",
    )


def check_upstream_proxy(preferred_port=DEFAULT_PORT, proxy_dir=None):
    """Validate AGY_UPSTREAM_PROXY, Built-in VPN config, or prior HTTPS_PROXY."""
    explicit = os.environ.get("AGY_UPSTREAM_PROXY", "").strip()
    if not explicit:
        builtin = _builtin_vpn_upstream_check(proxy_dir)
        if builtin is not None:
            return builtin
    prior = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or ""
    raw = explicit or prior.strip()
    if not raw:
        return CheckResult("upstream", True, "Direct connection (no upstream proxy)")

    try:
        host, port, norm = _parse_upstream_url(raw)
    except ValueError as exc:
        return CheckResult(
            "upstream",
            False,
            str(exc),
            DiagnosticIssue(
                code="UPSTREAM_INVALID",
                title_en="Invalid upstream proxy configuration",
                problem_en=f"The configured upstream proxy '{raw}' is not a valid HTTP/HTTPS proxy URL.",
                solutions_en=[
                    "Check your VPN / system proxy settings or AGY_UPSTREAM_PROXY.",
                    "Use format http://127.0.0.1:PORT or unset AGY_UPSTREAM_PROXY if not needed.",
                ],
                details=str(exc),
            ),
        )

    blocked_ports = {preferred_port}
    pf_port = read_port_file(proxy_dir)
    if pf_port:
        blocked_ports.add(pf_port)
    if _is_loopback_host(host) and port in blocked_ports:
        if not explicit:
            # Ignore self-referential inherited HTTPS_PROXY (same behavior as agy wrapper)
            builtin = _builtin_vpn_upstream_check(proxy_dir)
            if builtin is not None:
                return builtin
            return CheckResult("upstream", True, "Direct connection (ignored self HTTPS_PROXY)")
        return CheckResult(
            "upstream",
            False,
            f"Upstream proxy points to agy-proxy itself ({host}:{port})",
            DiagnosticIssue(
                code="UPSTREAM_SELF_LOOP",
                title_en="Proxy loop detected",
                problem_en=f"AGY_UPSTREAM_PROXY ({norm}) points to agy-proxy's own port ({port}).",
                solutions_en=[
                    "Set AGY_UPSTREAM_PROXY to your VPN's local proxy port (for example http://127.0.0.1:10809), not 8899.",
                    "Or unset AGY_UPSTREAM_PROXY if your VPN works at the system/TUN level.",
                ],
                details=f"Configured: {norm}",
            ),
        )

    try:
        with socket.create_connection((host, port), timeout=1.5):
            return CheckResult("upstream", True, f"Upstream proxy reachable ({host}:{port})")
    except OSError as exc:
        if not explicit:
            # Stale inherited HTTPS_PROXY in shell shouldn't block unless explicit,
            # though we still warn in doctor mode.
            return CheckResult("upstream", True, f"Inherited HTTPS_PROXY unreachable ({host}:{port}); will bypass")
        return CheckResult(
            "upstream",
            False,
            f"Upstream proxy {host}:{port} is not reachable",
            DiagnosticIssue(
                code="UPSTREAM_UNREACHABLE",
                title_en="Cannot connect to your VPN / upstream proxy",
                problem_en=f"AGY_UPSTREAM_PROXY is set to {norm}, but nothing is listening on {host}:{port}.",
                solutions_en=[
                    "Start your VPN / local proxy client first, or check its listening port.",
                    "If you don't use an upstream HTTP proxy, unset AGY_UPSTREAM_PROXY.",
                ],
                details=f"{norm} -> {exc}",
            ),
        )


def _openssl_install_issue():
    if sys.platform == "win32":
        cmds = ["winget install ShiningLight.OpenSSL.Light", "choco install openssl"]
        sol_en = [
            "Install OpenSSL for Windows (or Git for Windows which includes openssl.exe).",
            "Run one of the commands below in PowerShell/CMD, then reopen this app:",
        ]
    elif sys.platform == "darwin":
        cmds = ["xcode-select --install", "brew install openssl"]
        sol_en = [
            "Install Apple Command Line Tools or Homebrew OpenSSL in Terminal:",
            "Then double-click Antigravity (Proxy) again.",
        ]
    else:
        cmds = ["sudo apt update && sudo apt install -y openssl", "sudo dnf install -y openssl"]
        sol_en = [
            "Install the openssl package using your Linux package manager:",
            "Then click the launcher again.",
        ]
    return DiagnosticIssue(
        code="MISSING_OPENSSL",
        title_en="OpenSSL is not installed",
        problem_en="agy-proxy needs the 'openssl' tool to generate its local HTTPS certificate.",
        solutions_en=sol_en,
        details=f"Platform: {sys.platform}, PATH: {os.environ.get('PATH', '')}",
        commands=cmds,
    )


def find_antigravity_app():
    """Locate the Antigravity desktop app or executable for the current OS."""
    override = os.environ.get("AGY_APP_PATH", "").strip()
    if override and os.path.exists(override):
        return override

    if sys.platform == "darwin":
        for p in (
            "/Applications/Antigravity.app",
            os.path.expanduser("~/Applications/Antigravity.app"),
        ):
            if os.path.isdir(p):
                return p
        try:
            out = subprocess.check_output(
                ["mdfind", f"kMDItemCFBundleIdentifier == '{MAC_BUNDLE_ID}'"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            for line in out.splitlines():
                p = line.strip()
                if p and os.path.isdir(p):
                    return p
        except Exception:
            pass
        return None

    if sys.platform == "win32":
        which_exe = shutil.which("Antigravity.exe") or shutil.which("antigravity")
        if which_exe and os.path.isfile(which_exe):
            return which_exe
        candidates = []
        for env_var in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"):
            base = os.environ.get(env_var)
            if not base:
                continue
            candidates.extend([
                os.path.join(base, "Programs", "Antigravity", "Antigravity.exe"),
                os.path.join(base, "Antigravity", "Antigravity.exe"),
            ])
        for p in candidates:
            if os.path.isfile(p):
                return p
        try:
            import winreg
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                for subkey in (
                    r"Software\Microsoft\Windows\CurrentVersion\App Paths\Antigravity.exe",
                ):
                    try:
                        with winreg.OpenKey(hive, subkey) as k:
                            val, _ = winreg.QueryValueEx(k, None)
                            val = (val or "").strip().strip('"')
                            if val and os.path.isfile(val):
                                return val
                    except OSError:
                        pass
        except Exception:
            pass
        return None

    # Linux / BSD
    which_bin = shutil.which("antigravity")
    if which_bin and os.path.isfile(which_bin):
        return which_bin
    linux_candidates = [
        "/usr/bin/antigravity",
        "/usr/local/bin/antigravity",
        "/opt/Antigravity/antigravity",
        "/opt/antigravity/antigravity",
        os.path.expanduser("~/.local/bin/antigravity"),
        os.path.expanduser("~/.local/share/Antigravity/antigravity"),
        os.path.expanduser("~/Applications/Antigravity/antigravity"),
    ]
    for p in linux_candidates:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def _app_not_found_issue():
    if sys.platform == "darwin":
        hint = "Install Antigravity.app into /Applications (or set AGY_APP_PATH)."
        cmds = ["ls -la /Applications/Antigravity.app"]
    elif sys.platform == "win32":
        hint = r"Install Antigravity (usually %LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe) or set AGY_APP_PATH."
        cmds = [r'dir "%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe"']
    else:
        hint = "Install Antigravity so 'antigravity' is in PATH (or /opt/Antigravity/antigravity), or set AGY_APP_PATH."
        cmds = ["which antigravity || find /opt /usr -maxdepth 3 -iname '*antigravity*' 2>/dev/null"]

    return DiagnosticIssue(
        code="APP_NOT_FOUND",
        title_en="Antigravity app not found",
        problem_en="Could not find the Antigravity desktop application on this computer.",
        solutions_en=[
            hint,
            "If Antigravity is installed in a custom folder, set the AGY_APP_PATH environment variable to its full path.",
        ],
        details=f"OS: {sys.platform}, AGY_APP_PATH={os.environ.get('AGY_APP_PATH', '<unset>')}",
        commands=cmds,
    )


def _is_antigravity_running():
    return bool(_list_antigravity_pids())


def _list_win32_antigravity_pairs():
    """Return list of (pid, ppid) tuples for running Antigravity.exe processes via Win32 API."""
    if sys.platform != "win32":
        return []
    try:
        import ctypes
        from ctypes import wintypes

        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_wchar * 260),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        kernel32.Process32FirstW.restype = wintypes.BOOL
        kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        kernel32.Process32NextW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap == INVALID_HANDLE_VALUE or not snap:
            return []
        pairs = []
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
                while True:
                    if entry.szExeFile.lower() == "antigravity.exe":
                        pairs.append((int(entry.th32ProcessID), int(entry.th32ParentProcessID)))
                    if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                        break
        finally:
            kernel32.CloseHandle(snap)
        return pairs
    except Exception:
        return []


def _list_antigravity_pids():
    """Return a list of running root/main Antigravity PIDs as ints."""
    if sys.platform == "darwin":
        r = subprocess.run(["pgrep", "-x", "Antigravity"], capture_output=True, text=True)
        if r.returncode != 0:
            return []
        return [int(line.strip()) for line in (r.stdout or "").splitlines() if line.strip().isdigit()]

    if sys.platform == "win32":
        pairs = _list_win32_antigravity_pairs()
        if not pairs:
            return []
        all_pids = {pid for pid, _ in pairs}
        roots = [pid for pid, ppid in pairs if ppid not in all_pids]
        return roots or list(all_pids)

    # Linux / BSD: check pgrep -x antigravity
    r = subprocess.run(["pgrep", "-x", "antigravity"], capture_output=True, text=True)
    if r.returncode != 0:
        return []
    return [int(line.strip()) for line in (r.stdout or "").splitlines() if line.strip().isdigit()]


def _pid_alive(pid):
    if not pid or pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.windll.kernel32
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return ctypes.get_last_error() == 5 or kernel32.GetLastError() == 5
            try:
                code = wintypes.DWORD()
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return code.value == STILL_ACTIVE
                return True
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            r = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                **_subprocess_flags(),
            )
            return f'"{pid}"' in (r.stdout or "")
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def _read_attached_pids(proxy_dir):
    path = os.path.join(proxy_dir, "attached.pids")
    if not os.path.isfile(path):
        return set()
    out = set()
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s.isdigit():
                    out.add(int(s))
    except OSError:
        pass
    return out


def _record_attached_pids(proxy_dir, pids):
    if not pids:
        return
    os.makedirs(proxy_dir, exist_ok=True)
    path = os.path.join(proxy_dir, "attached.pids")
    alive = [p for p in (_read_attached_pids(proxy_dir) | set(pids)) if _pid_alive(p)]
    try:
        tmp = f"{path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for p in sorted(alive):
                f.write(f"{p}\n")
        os.replace(tmp, path)
    except OSError:
        pass


def _win32_process_has_proxy_env(pid):
    """Return True if a Windows process environment contains agy-proxy injection markers."""
    if sys.platform != "win32" or not pid or pid <= 0:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        # Offsets below are for native 64-bit processes under 64-bit Python.
        if ctypes.sizeof(ctypes.c_void_p) != 8:
            return False

        PROCESS_QUERY_INFORMATION = 0x0400
        PROCESS_VM_READ = 0x0010
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ntdll = ctypes.WinDLL("ntdll")

        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.ReadProcessMemory.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
        kernel32.IsWow64Process.restype = wintypes.BOOL

        class PROCESS_BASIC_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("Reserved1", ctypes.c_void_p),
                ("PebBaseAddress", ctypes.c_void_p),
                ("Reserved2", ctypes.c_void_p * 2),
                ("UniqueProcessId", ctypes.c_void_p),
                ("Reserved3", ctypes.c_void_p),
            ]

        ntdll.NtQueryInformationProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG),
        ]
        ntdll.NtQueryInformationProcess.restype = ctypes.c_long

        handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, int(pid))
        if not handle:
            return False
        try:
            is_wow64 = wintypes.BOOL()
            if kernel32.IsWow64Process(handle, ctypes.byref(is_wow64)) and is_wow64.value:
                return False

            pbi = PROCESS_BASIC_INFORMATION()
            ret_len = wintypes.ULONG()
            status = ntdll.NtQueryInformationProcess(
                handle, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret_len)
            )
            if status != 0 or not pbi.PebBaseAddress:
                return False

            read_bytes = ctypes.c_size_t()
            proc_params = ctypes.c_void_p()
            if not kernel32.ReadProcessMemory(
                handle,
                ctypes.c_void_p(pbi.PebBaseAddress + 0x20),
                ctypes.byref(proc_params),
                ctypes.sizeof(proc_params),
                ctypes.byref(read_bytes),
            ) or not proc_params.value:
                return False

            env_ptr = ctypes.c_void_p()
            env_size = ctypes.c_size_t()
            if not kernel32.ReadProcessMemory(
                handle,
                ctypes.c_void_p(proc_params.value + 0x80),
                ctypes.byref(env_ptr),
                ctypes.sizeof(env_ptr),
                ctypes.byref(read_bytes),
            ) or not env_ptr.value:
                return False

            if not kernel32.ReadProcessMemory(
                handle,
                ctypes.c_void_p(proc_params.value + 0x3F0),
                ctypes.byref(env_size),
                ctypes.sizeof(env_size),
                ctypes.byref(read_bytes),
            ):
                return False

            size = int(env_size.value or 0)
            if size <= 0:
                return False
            buf = ctypes.create_string_buffer(min(size, 262144))
            if not kernel32.ReadProcessMemory(handle, env_ptr, buf, len(buf), ctypes.byref(read_bytes)):
                return False

            env_text = buf.raw[: read_bytes.value].decode("utf-16-le", errors="ignore")
            proxy_prefix = f"https_proxy=http://{DEFAULT_HOST}:"
            for entry in env_text.split("\x00"):
                if not entry:
                    continue
                low = entry.lower()
                if low == "agy_proxy_attached=1" or low.startswith(proxy_prefix):
                    return True
            return False
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return False


def is_process_attached(pid, proxy_dir=None):
    """Return True if Antigravity PID already has agy-proxy environment injected."""
    pdir = proxy_dir or _proxy_dir()
    if pid in _read_attached_pids(pdir):
        return True
    if sys.platform == "win32":
        return _win32_process_has_proxy_env(pid)
    if sys.platform == "darwin":
        try:
            r = subprocess.run(
                ["ps", "eww", "-p", str(pid), "-o", "command="],
                capture_output=True,
                text=True,
                timeout=2,
            )
            out = r.stdout or ""
            return ("AGY_PROXY_ATTACHED=1" in out) or (f"HTTPS_PROXY=http://{DEFAULT_HOST}:" in out)
        except Exception:
            return False
    if sys.platform.startswith("linux"):
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                env_raw = f.read()
            return (b"AGY_PROXY_ATTACHED=1" in env_raw) or (
                f"HTTPS_PROXY=http://{DEFAULT_HOST}:".encode() in env_raw
            )
        except OSError:
            return False
    return False


def find_unattached_antigravity(proxy_dir=None):
    """Return list of running Antigravity root PIDs that do NOT have proxy env."""
    pdir = proxy_dir or _proxy_dir()
    if sys.platform == "win32":
        pairs = _list_win32_antigravity_pairs()
        if not pairs:
            return []
        all_pids = {pid for pid, _ in pairs}
        attached = _read_attached_pids(pdir)
        # Electron on Windows spawns child/helper/updater processes after launch and
        # may hand off single-instance launches to an already-attached session.
        # If any running Antigravity.exe or its parent is already recorded as attached,
        # or actually carries AGY_PROXY_ATTACHED=1 / local HTTPS_PROXY in its env block,
        # record the live tree and do not kill/relaunch the IDE.
        if (
            any(p in attached for p in all_pids)
            or any(ppid in attached for _, ppid in pairs)
            or any(_win32_process_has_proxy_env(p) for p in all_pids)
        ):
            _record_attached_pids(pdir, all_pids)
            return []
        roots = [pid for pid, ppid in pairs if ppid not in all_pids]
        return roots or list(all_pids)
    pids = _list_antigravity_pids()
    return [p for p in pids if not is_process_attached(p, pdir)]


def _quit_antigravity(timeout=8.0):
    if not _is_antigravity_running():
        return True
    if sys.platform == "darwin":
        subprocess.run(
            ["osascript", "-e", 'tell application "Antigravity" to quit'],
            capture_output=True,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not _is_antigravity_running():
                return True
            time.sleep(0.25)
        subprocess.run(["pkill", "-x", "Antigravity"], capture_output=True)
        time.sleep(0.5)
        return not _is_antigravity_running()

    if sys.platform == "win32":
        subprocess.run(["taskkill", "/IM", "Antigravity.exe"], capture_output=True, **_subprocess_flags())
        deadline = time.monotonic() + min(timeout, 5.0)
        while time.monotonic() < deadline:
            if not _is_antigravity_running():
                return True
            time.sleep(0.25)
        subprocess.run(["taskkill", "/F", "/IM", "Antigravity.exe"], capture_output=True, **_subprocess_flags())
        time.sleep(0.5)
        return not _is_antigravity_running()

    subprocess.run(["pkill", "-TERM", "-x", "antigravity"], capture_output=True)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _is_antigravity_running():
            return True
        time.sleep(0.25)
    subprocess.run(["pkill", "-KILL", "-x", "antigravity"], capture_output=True)
    time.sleep(0.4)
    return not _is_antigravity_running()


def _check_ca_files(proxy_dir):
    ca_only = os.path.join(proxy_dir, "ca", "ca.pem")
    ca_bundle = os.path.join(proxy_dir, "ca", "ca-bundle.pem")
    if not os.path.isfile(ca_only) or os.path.getsize(ca_only) == 0:
        return None, None, DiagnosticIssue(
            code="CA_MISSING",
            title_en="Local proxy certificate is missing",
            problem_en=f"Expected CA file at {ca_only}, but it is missing or empty.",
            solutions_en=[
                "Delete the 'ca' folder inside the agy-proxy config directory and launch again so it regenerates.",
                "Make sure 'openssl' works and your user has write permission to the config directory.",
            ],
            details=_tail_file(os.path.join(proxy_dir, "proxy.log")),
        )
    cert_file = ca_bundle if (os.path.isfile(ca_bundle) and os.path.getsize(ca_bundle) > 0) else ca_only
    return ca_only, cert_file, None


def start_proxy_if_needed(proxy_script, preferred_port=DEFAULT_PORT, proxy_dir=None, wait_timeout=6.0):
    """Ensure agy_proxy.py is running and healthy; return (port, DiagnosticIssue|None)."""
    pdir = proxy_dir or _proxy_dir()
    is_default_setup = (
        preferred_port == DEFAULT_PORT
        and os.path.abspath(pdir) == os.path.abspath(os.path.expanduser("~/.config/agy-proxy"))
    )
    ca_exists = os.path.isfile(os.path.join(pdir, "ca", "ca.pem"))
    existing = find_healthy_port(preferred_port, pdir, check_fallbacks=is_default_setup)
    if existing is not None and ca_exists:
        return existing, None

    # If a proxy process is already starting up (e.g. via LaunchAgent/systemd), wait briefly
    # for it to finish initializing instead of spawning a competing duplicate instance.
    pid_file = os.path.join(pdir, "proxy.pid")
    starting_pid = None
    if os.path.isfile(pid_file):
        try:
            with open(pid_file, encoding="utf-8") as pf:
                raw_pid = pf.read().strip()
            if raw_pid.isdigit() and _pid_alive(int(raw_pid)):
                starting_pid = int(raw_pid)
        except OSError:
            pass
    if starting_pid is not None:
        wait_until = time.monotonic() + min(float(wait_timeout), 4.0)
        while time.monotonic() < wait_until and _pid_alive(starting_pid):
            existing = find_healthy_port(preferred_port, pdir, check_fallbacks=is_default_setup)
            if existing is not None and os.path.isfile(os.path.join(pdir, "ca", "ca.pem")):
                return existing, None
            time.sleep(0.15)

    # Check if preferred_port AND all fallback ports are occupied by something else.
    if is_port_in_use(preferred_port) and not is_proxy_healthy(preferred_port):
        free_fallback = any(not is_port_in_use(p) for p in FALLBACK_PORTS)
        if not free_fallback:
            cmds = (
                [f"netstat -ano | findstr :{preferred_port}"]
                if sys.platform == "win32"
                else [f"lsof -i :{preferred_port}"]
            )
            return None, DiagnosticIssue(
                code="PORT_CONFLICT",
                title_en=f"Ports {preferred_port}-{FALLBACK_PORTS[-1]} are all busy",
                problem_en=f"Another program is using port {preferred_port} (and fallback ports 8900-8909).",
                solutions_en=[
                    "Close the program using port 8899, or set AGY_PROXY_PORT=8920 before launching.",
                ],
                commands=cmds,
            )

    os.makedirs(pdir, exist_ok=True)
    err_log = os.path.join(pdir, "startup.err")
    proxy_log = os.path.join(pdir, "proxy.log")

    env = os.environ.copy()
    env["AGY_PROXY_DIR"] = pdir
    python_exe = sys.executable or "python3"
    # On Windows, prefer pythonw.exe for detached proxy process if available alongside python.exe
    if sys.platform == "win32" and python_exe.lower().endswith("python.exe"):
        pw = python_exe[:-10] + "pythonw.exe"
        if os.path.isfile(pw):
            python_exe = pw

    cmd = [python_exe, proxy_script, "--port", str(preferred_port)]
    try:
        err_fh = open(err_log, "w", encoding="utf-8")
        proc = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=err_fh,
            stderr=subprocess.STDOUT,
            **_detached_flags(),
        )
        err_fh.close()
    except OSError as exc:
        return None, DiagnosticIssue(
            code="PROXY_SPAWN_FAILED",
            title_en="Failed to start proxy process",
            problem_en=f"Could not launch {proxy_script}: {exc}",
            solutions_en=[
                "Verify Python 3 is installed correctly and agy_proxy.py is readable.",
            ],
            details=str(exc),
        )

    deadline = time.monotonic() + wait_timeout
    while time.monotonic() < deadline:
        port = find_healthy_port(preferred_port, pdir, check_fallbacks=False)
        if port is not None:
            return port, None
        if proc.poll() is not None:
            break
        time.sleep(0.15)

    details = _tail_file(err_log) or _tail_file(proxy_log)
    if "openssl" in details.lower() and ("not found" in details.lower() or "filenotfounderror" in details.lower()):
        return None, _openssl_install_issue()

    return None, DiagnosticIssue(
        code="PROXY_START_FAILED",
        title_en="agy-proxy failed to start",
        problem_en=f"The background proxy did not become healthy on 127.0.0.1:{preferred_port}.",
        solutions_en=[
            "Check your firewall/antivirus — make sure local connections to 127.0.0.1 are allowed.",
            "Inspect the error details below or run diagnostic mode (--doctor) for more info.",
        ],
        details=details or f"Exit code: {proc.poll()}",
        commands=[f'"{sys.executable}" "{proxy_script}" --port {preferred_port}'],
    )


def launch_antigravity_app(app_path, port, ca_only, cert_file, keep_running=False, proxy_dir=None):
    """Launch Antigravity desktop app with proxy and CA environment variables."""
    pdir = proxy_dir or _proxy_dir()
    if _is_antigravity_running():
        if keep_running:
            return DiagnosticIssue(
                code="APP_ALREADY_RUNNING",
                title_en="Antigravity is already running",
                problem_en="Antigravity is already running (possibly without proxy settings) and --keep was passed.",
                solutions_en=[
                    "Quit Antigravity completely and click the launcher again.",
                ],
            )
        if not _quit_antigravity():
            return DiagnosticIssue(
                code="APP_QUIT_FAILED",
                title_en="Could not close running Antigravity",
                problem_en="Antigravity is running without the proxy and did not exit cleanly.",
                solutions_en=[
                    "Manually quit Antigravity (check system tray / menu bar / Task Manager), then try again.",
                ],
            )

    proxy_url = f"http://{DEFAULT_HOST}:{port}"
    env_pairs = {
        "HTTPS_PROXY": proxy_url,
        "https_proxy": proxy_url,
        "HTTP_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "SSL_CERT_FILE": cert_file,
        "NODE_EXTRA_CA_CERTS": ca_only,
        "AGY_CA_CERT": ca_only,
        "AGY_PROXY_ATTACHED": "1",
        "AG_LS_PROXY": "",
    }

    try:
        if sys.platform == "darwin":
            cmd = ["open"]
            if os.path.isdir(app_path) and app_path.endswith(".app"):
                cmd.extend(["-a", app_path])
            else:
                cmd.extend(["-b", MAC_BUNDLE_ID])
            for k, v in env_pairs.items():
                cmd.extend(["--env", f"{k}={v}"])
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                return DiagnosticIssue(
                    code="APP_LAUNCH_FAILED",
                    title_en="macOS failed to open Antigravity",
                    problem_en=f"Command 'open' returned code {res.returncode}.",
                    solutions_en=[
                        "Try opening Antigravity.app once manually to clear any macOS Gatekeeper prompt, then retry.",
                    ],
                    details=(res.stderr or res.stdout or "").strip(),
                )
            for _ in range(12):
                pids = _list_antigravity_pids()
                if pids:
                    _record_attached_pids(pdir, pids)
                    break
                time.sleep(0.15)
            return None

        env = os.environ.copy()
        env.update(env_pairs)
        proc = subprocess.Popen(
            [app_path],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            **_detached_flags(),
        )
        pids_to_record = [proc.pid]
        if sys.platform == "win32":
            for step in range(8):
                time.sleep(0.2)
                live_pairs = _list_win32_antigravity_pairs()
                for lp, _ in live_pairs:
                    if lp not in pids_to_record:
                        pids_to_record.append(lp)
                if step >= 2 and len(live_pairs) > 1:
                    break
        _record_attached_pids(pdir, pids_to_record)
        return None
    except OSError as exc:
        return DiagnosticIssue(
            code="APP_LAUNCH_FAILED",
            title_en="Failed to launch Antigravity",
            problem_en=f"Could not start {app_path}: {exc}",
            solutions_en=[
                "Check that the Antigravity executable exists and has run permissions.",
            ],
            details=str(exc),
        )


def check_conflicting_unlockers(preferred_port=DEFAULT_PORT, proxy_dir=None):
    """Detect conflicting external Antigravity proxies/watchdogs (e.g. agunlocker)."""
    pdir = proxy_dir or _proxy_dir()
    ag_ls_proxy = os.environ.get("AG_LS_PROXY", "").strip()
    conflicts = []
    if ag_ls_proxy:
        own_ports = {preferred_port} | set(FALLBACK_PORTS)
        pf = read_port_file(pdir)
        if pf:
            own_ports.add(pf)
        try:
            _, up_port, _ = _parse_upstream_url(ag_ls_proxy)
        except ValueError:
            up_port = None
        if up_port not in own_ports:
            conflicts.append(f"AG_LS_PROXY={ag_ls_proxy}")
    if sys.platform == "darwin":
        la_dir = os.path.expanduser("~/Library/LaunchAgents")
        for plist in (
            "com.agunlocker.watchdog.plist",
            "com.agunlocker.proxy.plist",
            "com.agunlocker.env.plist",
        ):
            p = os.path.join(la_dir, plist)
            if os.path.isfile(p):
                conflicts.append(p)
    if not conflicts:
        return CheckResult("Conflicting Proxies", True, "None detected")

    cmds = []
    if sys.platform == "darwin":
        cmds = [
            "launchctl bootout gui/$(id -u)/com.agunlocker.watchdog 2>/dev/null || true",
            "launchctl bootout gui/$(id -u)/com.agunlocker.proxy 2>/dev/null || true",
            "launchctl bootout gui/$(id -u)/com.agunlocker.env 2>/dev/null || true",
            "launchctl unsetenv AG_LS_PROXY 2>/dev/null || true",
        ]
    return CheckResult(
        "Conflicting Proxies",
        False,
        "Found external proxy/watchdog: " + ", ".join(conflicts),
        DiagnosticIssue(
            code="CONFLICTING_PROXY",
            title_en="Another Antigravity proxy/watchdog is active",
            problem_en="Another Antigravity unlocker (agunlocker / AG_LS_PROXY) is installed alongside agy-proxy, which can cause login location flashes or process restarts.",
            solutions_en=[
                "Disable the conflicting LaunchAgents/service if you want agy-proxy to manage Antigravity cleanly.",
            ],
            details="\n".join(conflicts),
            commands=cmds,
        ),
    )


def run_diagnostics(preferred_port=DEFAULT_PORT, proxy_dir=None, start_if_needed=False):
    """Run all system & proxy checks and return a list of CheckResult."""
    pdir = proxy_dir or _proxy_dir()
    results = []

    # 1. Python
    py_ok = sys.version_info >= (3, 8)
    results.append(CheckResult(
        "Python 3.8+",
        py_ok,
        f"Python {sys.version.split()[0]} ({sys.executable})",
        None if py_ok else DiagnosticIssue(
            code="PYTHON_OLD",
            title_en="Python 3.8 or newer is required",
            problem_en=f"Found Python {sys.version.split()[0]}.",
            solutions_en=["Install Python 3.10+ from https://www.python.org/downloads/"],
        ),
    ))

    # 2. OpenSSL
    openssl_bin = find_openssl()
    results.append(CheckResult(
        "OpenSSL",
        bool(openssl_bin),
        openssl_bin or "Not found in PATH",
        None if openssl_bin else _openssl_install_issue(),
    ))

    # 3. Proxy script
    proxy_script = find_proxy_script(pdir)
    results.append(CheckResult(
        "agy_proxy.py",
        bool(proxy_script),
        proxy_script or f"Not found in {_script_dir()} or {pdir}",
        None if proxy_script else DiagnosticIssue(
            code="MISSING_PROXY_SCRIPT",
            title_en="agy_proxy.py is missing",
            problem_en=f"Could not find agy_proxy.py in {pdir} or {_script_dir()}.",
            solutions_en=["Re-run the starter (Start-Mac.command / Start-Linux.sh / Start-Windows.bat) from the AgyConnect folder."],
        ),
    ))

    # 4. Upstream proxy
    up_res = check_upstream_proxy(preferred_port, pdir)
    results.append(up_res)

    # 5. Proxy health (optionally start)
    port = find_healthy_port(preferred_port, pdir, check_fallbacks=True)
    if port is None and start_if_needed and proxy_script and openssl_bin and up_res.ok:
        port, start_issue = start_proxy_if_needed(proxy_script, preferred_port, pdir)
        results.append(CheckResult(
            "Proxy Service",
            port is not None,
            f"Listening on 127.0.0.1:{port}" if port else "Not running",
            start_issue,
        ))
    else:
        results.append(CheckResult(
            "Proxy Service",
            port is not None,
            f"Healthy on 127.0.0.1:{port}" if port else f"Not running yet on {preferred_port}",
            None if port is not None else DiagnosticIssue(
                code="PROXY_NOT_RUNNING",
                title_en="Proxy is not running yet",
                problem_en="Click the Antigravity (Proxy) launcher to start it automatically.",
                solutions_en=["Run the 1-click launcher without --doctor to start the proxy and open Antigravity."],
            ),
        ))

    # 6. CA files
    ca_only = os.path.join(pdir, "ca", "ca.pem")
    ca_bundle = os.path.join(pdir, "ca", "ca-bundle.pem")
    ca_ok = os.path.isfile(ca_only) and os.path.getsize(ca_only) > 0
    bundle_ok = os.path.isfile(ca_bundle) and os.path.getsize(ca_bundle) > 0
    if ca_ok and bundle_ok:
        ca_msg = f"CA & bundle ready ({ca_bundle})"
        ca_issue = None
    elif ca_ok:
        ca_msg = f"CA ready ({ca_only}); bundle missing"
        ca_issue = None
    else:
        ca_msg = "CA not generated yet (created on first proxy start)"
        ca_issue = None if port is None else _check_ca_files(pdir)[2]
    results.append(CheckResult("CA Certificates", ca_issue is None and (ca_ok or port is None), ca_msg, ca_issue))

    # 7. Antigravity app
    app_path = find_antigravity_app()
    results.append(CheckResult(
        "Antigravity App",
        bool(app_path),
        app_path or "Not found",
        None if app_path else _app_not_found_issue(),
    ))

    # 8. Conflicting external proxies
    results.append(check_conflicting_unlockers(preferred_port, pdir))

    return results


def write_diagnostic_report(results, primary_issue=None, proxy_dir=None, lang="en"):
    """Write a self-contained HTML diagnostic report and text summary."""
    pdir = proxy_dir or _proxy_dir()
    os.makedirs(pdir, exist_ok=True)
    html_path = os.path.join(pdir, "diagnostic-report.html")
    txt_path = os.path.join(pdir, "last-error.txt")
    log_tail = _tail_file(os.path.join(pdir, "proxy.log"), 25)
    err_tail = _tail_file(os.path.join(pdir, "startup.err"), 15)

    # Write plain-text error summary
    if primary_issue is not None:
        lines = [
            f"[{datetime.datetime.now().isoformat(timespec='seconds')}] {primary_issue.code}",
            f"PROBLEM: {primary_issue.title_en} - {primary_issue.problem_en}",
            "SOLUTIONS:",
            *[f"  - {s}" for s in primary_issue.solutions_en],
        ]
        if primary_issue.commands:
            lines.append("COMMANDS:")
            lines.extend([f"  $ {c}" for c in primary_issue.commands])
        if primary_issue.details:
            lines.append("DETAILS:")
            lines.append(primary_issue.details)
        try:
            with open(txt_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        except OSError:
            pass

    rows_html = []
    for r in results:
        badge = '<span class="ok">OK</span>' if r.ok else '<span class="fail">FAIL</span>'
        rows_html.append(
            f"<tr><td>{html.escape(r.name)}</td><td>{badge}</td>"
            f"<td><code>{html.escape(r.summary)}</code></td></tr>"
        )

    issue_block = ""
    if primary_issue is not None:
        sol_en_li = "".join(f"<li>{html.escape(s)}</li>" for s in primary_issue.solutions_en)
        cmds_html = "".join(
            f'<pre class="cmd">{html.escape(c)}</pre>' for c in primary_issue.commands
        )
        details_html = (
            f'<pre class="details">{html.escape(primary_issue.details)}</pre>'
            if primary_issue.details
            else ""
        )
        issue_block = f"""
        <div class="card error-card">
          <div class="lang-en">
            <h2>Problem: {html.escape(primary_issue.title_en)}</h2>
            <p>{html.escape(primary_issue.problem_en)}</p>
            <h3>How to fix</h3>
            <ol>{sol_en_li}</ol>
          </div>
          {cmds_html}
          {details_html}
        </div>
        """

    combined_logs = (err_tail + "\n" + log_tail).strip() or "(no log entries yet)"
    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>agy-proxy Diagnostics</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; line-height: 1.55; }}
  .wrap {{ max-width: 820px; margin: 0 auto; }}
  .header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }}
  button {{ background: #334155; color: #f8fafc; border: 1px solid #475569; border-radius: 8px;
            padding: 8px 14px; cursor: pointer; font-size: 14px; }}
  button:hover {{ background: #475569; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px 20px; margin-bottom: 16px; }}
  .error-card {{ border-color: #ef4444; background: #261622; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid #334155; font-size: 14px; }}
  .ok {{ background: #14532d; color: #86efac; padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 12px; }}
  .fail {{ background: #7f1d1d; color: #fca5a5; padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 12px; }}
  pre {{ background: #0b1220; padding: 12px; border-radius: 8px; overflow-x: auto; border: 1px solid #334155; font-size: 13px; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; word-break: break-all; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <h1>agy-proxy Diagnostics</h1>
  </div>
  {issue_block}
  <div class="card">
    <h3>System &amp; Proxy Checks</h3>
    <table>
      <thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead>
      <tbody>{"".join(rows_html)}</tbody>
    </table>
  </div>
  <div class="card">
    <h3>Recent Logs</h3>
    <p><code>{html.escape(pdir)}</code></p>
    <pre>{html.escape(combined_logs)}</pre>
  </div>
</div>
</body>
</html>
"""
    try:
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(doc)
    except OSError:
        return None
    return html_path


def format_issue_text(issue, lang="en"):
    """Format a DiagnosticIssue as readable plain text for native dialogs."""
    parts = [f"Problem: {issue.problem_en}", "", "How to fix:"]
    parts.extend(f"{i}. {s}" for i, s in enumerate(issue.solutions_en, 1))
    if issue.commands:
        parts.append("")
        parts.extend(issue.commands)
    if issue.details:
        snippet = issue.details.strip()
        if len(snippet) > 350:
            snippet = snippet[-350:]
        parts.extend(["", f"Details: {snippet}"])
    return "\n".join(parts)


def show_native_dialog(title, message, is_error=True, report_path=None):
    """Display a cross-platform native alert without requiring tkinter."""
    if sys.platform == "darwin":
        esc_title = title.replace("\\", "\\\\").replace('"', '\\"')
        esc_msg = message.replace("\\", "\\\\").replace('"', '\\"')
        if report_path:
            script = (
                f'set r to display alert "{esc_title}" message "{esc_msg}" '
                f'as {"critical" if is_error else "informational"} '
                f'buttons {{"OK", "Open Help Report"}} default button "OK"\n'
                f'if button returned of r is "Open Help Report" then return "OPEN"'
            )
        else:
            script = (
                f'display alert "{esc_title}" message "{esc_msg}" '
                f'as {"critical" if is_error else "informational"}'
            )
        try:
            res = subprocess.run(["osascript", "-e", script], capture_output=True, text=True)
            if "OPEN" in (res.stdout or "") and report_path:
                webbrowser.open(Path(report_path).resolve().as_uri())
            return True
        except Exception:
            pass

    elif sys.platform == "win32":
        try:
            import ctypes
            MB_OK = 0x0
            MB_YESNO = 0x4
            MB_ICONERROR = 0x10
            MB_ICONINFO = 0x40
            icon = MB_ICONERROR if is_error else MB_ICONINFO
            if report_path:
                msg = message + "\n\nOpen full diagnostic & solution report in your browser?"
                res = ctypes.windll.user32.MessageBoxW(0, msg, title, MB_YESNO | icon)
                if res == 6:  # IDYES
                    webbrowser.open(Path(report_path).resolve().as_uri())
            else:
                ctypes.windll.user32.MessageBoxW(0, message, title, MB_OK | icon)
            return True
        except Exception:
            pass

    else:
        # Linux / BSD
        if shutil.which("zenity"):
            cmd = ["zenity", "--error" if is_error else "--info", "--title", title, "--text", message, "--width=480"]
            if report_path:
                cmd.extend(["--extra-button", "Open Help Report"])
            try:
                res = subprocess.run(cmd, capture_output=True, text=True)
                if "Open Help Report" in (res.stdout or "") and report_path:
                    webbrowser.open(Path(report_path).resolve().as_uri())
                return True
            except Exception:
                pass
        if shutil.which("kdialog"):
            flag = "--error" if is_error else "--msgbox"
            try:
                subprocess.run(["kdialog", flag, message, "--title", title], capture_output=True)
                if is_error and report_path:
                    webbrowser.open(Path(report_path).resolve().as_uri())
                return True
            except Exception:
                pass

    # Headless / fallback: print to stderr and open HTML report if GUI display exists
    print(f"\n=== {title} ===\n{message}\n", file=sys.stderr)
    if is_error and report_path:
        print(f"Diagnostic report: {report_path}", file=sys.stderr)
        if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or sys.platform in ("darwin", "win32"):
            try:
                webbrowser.open(Path(report_path).resolve().as_uri())
            except Exception:
                pass
    return False


def _report_failure(issue, results, proxy_dir, lang="en", no_gui=False):
    report_path = write_diagnostic_report(results, primary_issue=issue, proxy_dir=proxy_dir, lang=lang)
    title = issue.title_en
    body = format_issue_text(issue, lang=lang)
    if no_gui:
        print(f"[ERROR] {title}\n{body}", file=sys.stderr)
        if report_path:
            print(f"Report: {report_path}", file=sys.stderr)
    else:
        show_native_dialog(title, body, is_error=True, report_path=report_path)


def _auto_save_connected_account(proxy_dir=None):
    """Best-effort auto-save/sync of any connected Antigravity account."""
    try:
        sdir = _script_dir()
        if sdir not in sys.path:
            sys.path.insert(0, sdir)
        import agy_accounts
        return agy_accounts.auto_save_active_account(pdir=proxy_dir or _proxy_dir())
    except Exception:
        return None


def run_one_click(args):
    pdir = _proxy_dir()
    lang = args.lang

    # Preflight checks before launching
    openssl_bin = find_openssl()
    if not openssl_bin:
        issue = _openssl_install_issue()
        _report_failure(issue, run_diagnostics(args.port, pdir), pdir, lang, no_gui=args.no_gui)
        return 1

    proxy_script = find_proxy_script(pdir)
    if not proxy_script:
        results = run_diagnostics(args.port, pdir)
        issue = next(r.issue for r in results if r.issue and r.issue.code == "MISSING_PROXY_SCRIPT")
        _report_failure(issue, results, pdir, lang, no_gui=args.no_gui)
        return 1

    up_res = check_upstream_proxy(args.port, pdir)
    if not up_res.ok:
        _report_failure(up_res.issue, run_diagnostics(args.port, pdir), pdir, lang, no_gui=args.no_gui)
        return 1

    app_path = find_antigravity_app()
    if not app_path:
        _report_failure(_app_not_found_issue(), run_diagnostics(args.port, pdir), pdir, lang, no_gui=args.no_gui)
        return 1

    port, start_issue = start_proxy_if_needed(proxy_script, preferred_port=args.port, proxy_dir=pdir)
    if start_issue is not None:
        _report_failure(start_issue, run_diagnostics(args.port, pdir), pdir, lang, no_gui=args.no_gui)
        return 1

    ca_only, cert_file, ca_issue = _check_ca_files(pdir)
    if ca_issue is not None:
        _report_failure(ca_issue, run_diagnostics(args.port, pdir), pdir, lang, no_gui=args.no_gui)
        return 1

    _auto_save_connected_account(pdir)

    launch_issue = launch_antigravity_app(
        app_path, port, ca_only, cert_file, keep_running=args.keep, proxy_dir=pdir
    )
    if launch_issue is not None:
        _report_failure(launch_issue, run_diagnostics(args.port, pdir), pdir, lang, no_gui=args.no_gui)
        return 1

    _auto_save_connected_account(pdir)
    return 0


def _acquire_watch_pid(proxy_dir):
    os.makedirs(proxy_dir, exist_ok=True)
    pid_file = os.path.join(proxy_dir, "watch.pid")
    if os.path.isfile(pid_file):
        try:
            with open(pid_file, encoding="utf-8") as f:
                old = f.read().strip()
            if old.isdigit() and int(old) != os.getpid() and _pid_alive(int(old)):
                return False
        except OSError:
            pass
    try:
        tmp = f"{pid_file}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(f"{os.getpid()}\n")
        os.replace(tmp, pid_file)
    except OSError:
        return True

    def _cleanup():
        try:
            if os.path.isfile(pid_file):
                with open(pid_file, encoding="utf-8") as f:
                    if f.read().strip() == str(os.getpid()):
                        os.remove(pid_file)
        except OSError:
            pass

    atexit.register(_cleanup)
    return True


def watch_step(preferred_port=DEFAULT_PORT, proxy_dir=None, lang="en", no_gui=False, last_err_code=None):
    """Single watcher tick: attach agy-proxy whenever Antigravity starts unproxied."""
    pdir = proxy_dir or _proxy_dir()
    unattached = find_unattached_antigravity(pdir)
    if not unattached:
        return None, last_err_code

    proxy_script = find_proxy_script(pdir)
    if not proxy_script:
        results = run_diagnostics(preferred_port, pdir)
        issue = next((r.issue for r in results if r.issue and r.issue.code == "MISSING_PROXY_SCRIPT"), None)
        if issue and issue.code != last_err_code:
            _report_failure(issue, results, pdir, lang, no_gui=no_gui)
            return False, issue.code
        return False, last_err_code

    port, start_issue = start_proxy_if_needed(proxy_script, preferred_port=preferred_port, proxy_dir=pdir)
    if start_issue is not None:
        if start_issue.code != last_err_code:
            _report_failure(start_issue, run_diagnostics(preferred_port, pdir), pdir, lang, no_gui=no_gui)
            return False, start_issue.code
        return False, last_err_code

    ca_only, cert_file, ca_issue = _check_ca_files(pdir)
    if ca_issue is not None:
        if ca_issue.code != last_err_code:
            _report_failure(ca_issue, run_diagnostics(preferred_port, pdir), pdir, lang, no_gui=no_gui)
            return False, ca_issue.code
        return False, last_err_code

    app_path = find_antigravity_app()
    if not app_path:
        issue = _app_not_found_issue()
        if issue.code != last_err_code:
            _report_failure(issue, run_diagnostics(preferred_port, pdir), pdir, lang, no_gui=no_gui)
            return False, issue.code
        return False, last_err_code

    launch_issue = launch_antigravity_app(
        app_path, port, ca_only, cert_file, keep_running=False, proxy_dir=pdir
    )
    if launch_issue is not None:
        if launch_issue.code != last_err_code:
            _report_failure(launch_issue, run_diagnostics(preferred_port, pdir), pdir, lang, no_gui=no_gui)
            return False, launch_issue.code
        return False, last_err_code
    return True, None


def run_watch(args, poll_interval=1.0, max_iterations=None, account_sync_interval=5.0):
    """Background daemon: keeps proxy ready, auto-attaches Antigravity, and auto-saves connected accounts."""
    pdir = _proxy_dir()
    if not _acquire_watch_pid(pdir):
        return 0

    proxy_script = find_proxy_script(pdir)
    if proxy_script and find_openssl():
        start_proxy_if_needed(proxy_script, preferred_port=args.port, proxy_dir=pdir)

    _auto_save_connected_account(pdir)
    last_err_code = None
    last_relaunch_at = 0.0
    relaunch_times = []
    last_account_sync_at = time.monotonic()
    iters = 0
    while max_iterations is None or iters < max_iterations:
        iters += 1
        now = time.monotonic()
        relaunch_times = [t for t in relaunch_times if (now - t) < 60.0]
        cooldown = 60.0 if len(relaunch_times) >= 3 else 4.0
        if (now - last_relaunch_at) >= cooldown:
            action, last_err_code = watch_step(
                preferred_port=args.port,
                proxy_dir=pdir,
                lang=args.lang,
                no_gui=args.no_gui,
                last_err_code=last_err_code,
            )
            if action is True:
                last_relaunch_at = time.monotonic()
                relaunch_times.append(last_relaunch_at)
                _auto_save_connected_account(pdir)
                last_account_sync_at = time.monotonic()
        if (time.monotonic() - last_account_sync_at) >= account_sync_interval:
            _auto_save_connected_account(pdir)
            last_account_sync_at = time.monotonic()
        if max_iterations is not None and iters >= max_iterations:
            break
        time.sleep(poll_interval)
    return 0


def run_doctor(args):
    pdir = _proxy_dir()
    results = run_diagnostics(args.port, pdir, start_if_needed=False)
    failed = [r for r in results if not r.ok]
    primary = failed[0].issue if failed else None
    report_path = write_diagnostic_report(results, primary_issue=primary, proxy_dir=pdir, lang=args.lang)

    for r in results:
        tag = "OK" if r.ok else "FAIL"
        print(f"[{tag}] {r.name}: {r.summary}")
    if report_path:
        print(f"Report: {report_path}")

    if not args.no_gui:
        if primary is not None:
            _report_failure(primary, results, pdir, args.lang, no_gui=False)
        else:
            msg = "All checks passed! agy-proxy and Antigravity are ready to run."
            show_native_dialog("agy-proxy Doctor", msg, is_error=False, report_path=report_path)
    return 1 if failed else 0


def run_ensure_proxy(args):
    """Ensure agy-proxy is running and print its active port (used by agy.cmd)."""
    pdir = _proxy_dir()
    if not find_openssl():
        print("agy: OpenSSL not found; cannot generate local CA.", file=sys.stderr)
        return 1
    proxy_script = find_proxy_script(pdir)
    if not proxy_script:
        print("agy: agy_proxy.py not found.", file=sys.stderr)
        return 1
    port, issue = start_proxy_if_needed(proxy_script, preferred_port=args.port, proxy_dir=pdir)
    if issue is not None or port is None:
        msg = issue.problem_en if issue is not None else "failed to start agy-proxy"
        print(f"agy: {msg}", file=sys.stderr)
        return 1
    print(port)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="1-click Antigravity + agy-proxy launcher & diagnostics")
    ap.add_argument("--port", type=int, default=int(os.environ.get("AGY_PROXY_PORT", DEFAULT_PORT)))
    ap.add_argument("--keep", action="store_true", help="Do not quit already-running Antigravity")
    ap.add_argument("--doctor", "--check", dest="doctor", action="store_true", help="Run full diagnostic checks")
    ap.add_argument("--watch", action="store_true", help="Run in background and auto-attach whenever Antigravity starts")
    ap.add_argument("--ensure-proxy", action="store_true", help="Start proxy if needed and print active port")
    ap.add_argument("--no-gui", action="store_true", help="Print diagnostics to stderr instead of GUI dialog")
    ap.add_argument("--lang", choices=("en", "fa"), default=os.environ.get("AGY_LANG", "en"))
    args = ap.parse_args(argv)

    if args.ensure_proxy:
        return run_ensure_proxy(args)
    if args.doctor:
        return run_doctor(args)
    if args.watch:
        return run_watch(args)
    return run_one_click(args)


if __name__ == "__main__":
    sys.exit(main())
