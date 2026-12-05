#!/usr/bin/env python3
"""
Interactive Terminal Control Center for AgyConnect.

Provides:
- Live system & proxy status overview (proxy health, auto-start service, CA,
  Antigravity attachment state, active Google account).
- Enable / Disable controls for the background proxy & OS auto-start service.
- Account Switcher menu (manual, local, cancel-safe, zero ban risk).
- CLI subcommands for scripting (`status`, `enable`, `disable`, `account ...`).
"""
import argparse
import atexit
import concurrent.futures
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import types
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import agy_accounts  # noqa: E402
import agy_browser_region  # noqa: E402
import agy_checker  # noqa: E402
import agy_launcher  # noqa: E402
import agy_version  # noqa: E402
import agy_vpn  # noqa: E402


_WIN_VT_CACHE = None


def _enable_win_vt():
    """Enable ANSI/VT processing on Windows conhost.exe when available."""
    global _WIN_VT_CACHE
    if sys.platform != "win32":
        return True
    if _WIN_VT_CACHE is not None:
        return _WIN_VT_CACHE
    if os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM") or os.environ.get("ANSICON"):
        _WIN_VT_CACHE = True
        return True
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            if kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                _WIN_VT_CACHE = True
                return True
    except Exception:
        pass
    _WIN_VT_CACHE = False
    return False


def _supports_color():
    if os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    if sys.platform == "win32":
        return _enable_win_vt()
    return os.environ.get("TERM", "") != "dumb"


def _c(text, code):
    if not _supports_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _green(t): return _c(t, "32;1")
def _red(t): return _c(t, "31;1")
def _yellow(t): return _c(t, "33;1")
def _cyan(t): return _c(t, "36;1")
def _dim(t): return _c(t, "2")
def _bold(t): return _c(t, "1")


def _proxy_dir():
    return agy_launcher._proxy_dir()


def _read_pid_file(path):
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            raw = f.read().strip()
        return int(raw) if raw.isdigit() else None
    except OSError:
        return None


def _stop_pid(pid, timeout=3.0):
    if not pid or not agy_launcher._pid_alive(pid):
        return True
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            capture_output=True,
            **agy_launcher._subprocess_flags(),
        )
        if agy_launcher._pid_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            import time
            deadline = time.monotonic() + min(1.0, float(timeout))
            while time.monotonic() < deadline:
                if not agy_launcher._pid_alive(pid):
                    return True
                time.sleep(0.05)
        return not agy_launcher._pid_alive(pid)
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return not agy_launcher._pid_alive(pid)
    import time
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not agy_launcher._pid_alive(pid):
            return True
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    return not agy_launcher._pid_alive(pid)


def _win_startup_shortcut():
    appdata = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Roaming")
    return os.path.join(
        appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup",
        "AgyConnect Auto-Attach.lnk",
    )


def _service_status(pdir):
    """Return (kind, installed, enabled) for the OS auto-start service/watcher."""
    if sys.platform == "darwin":
        plist = os.path.expanduser("~/Library/LaunchAgents/com.agy-proxy.plist")
        disabled_plist = plist + ".disabled"
        installed = os.path.isfile(plist) or os.path.isfile(disabled_plist)
        if os.path.isfile(plist):
            uid = os.getuid() if hasattr(os, "getuid") else 0
            r = subprocess.run(
                ["launchctl", "print", f"gui/{uid}/com.agy-proxy"],
                capture_output=True,
                text=True,
            )
            return "LaunchAgent", installed, (r.returncode == 0)
        return "LaunchAgent", installed, False

    if sys.platform == "win32":
        startup_lnk = _win_startup_shortcut()
        watch_pid = _read_pid_file(os.path.join(pdir, "watch.pid"))
        installed = os.path.isfile(startup_lnk) or os.path.isfile(startup_lnk + ".disabled")
        enabled = os.path.isfile(startup_lnk) or (watch_pid is not None and agy_launcher._pid_alive(watch_pid))
        return "Startup Watcher", installed, enabled

    svc = os.path.expanduser("~/.config/systemd/user/agy-proxy.service")
    installed = os.path.isfile(svc)
    if installed and shutil.which("systemctl"):
        r = subprocess.run(
            ["systemctl", "--user", "is-enabled", "agy-proxy.service"],
            capture_output=True,
            text=True,
        )
        return "systemd --user", True, (r.returncode == 0)
    return "systemd --user", installed, False


def _use_fallbacks(preferred_port, pdir):
    return (
        preferred_port == agy_launcher.DEFAULT_PORT
        and os.path.abspath(pdir) == os.path.abspath(os.path.expanduser("~/.config/agy-proxy"))
    )


def collect_system_status(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None):
    """Gather current proxy, CA, Antigravity app, service, and account status."""
    pdir = pdir or _proxy_dir()
    port = agy_launcher.find_healthy_port(
        preferred_port, pdir, check_fallbacks=_use_fallbacks(preferred_port, pdir)
    )
    proxy_pid = _read_pid_file(os.path.join(pdir, "proxy.pid"))
    ca_pem = os.path.join(pdir, "ca", "ca.pem")
    ca_ready = os.path.isfile(ca_pem) and os.path.getsize(ca_pem) > 0

    pids = agy_launcher._list_antigravity_pids()
    app_running = bool(pids)
    attached = app_running and not bool(agy_launcher.find_unattached_antigravity(pdir))

    svc_kind, svc_installed, svc_enabled = _service_status(pdir)
    up_res = agy_launcher.check_upstream_proxy(preferred_port, pdir)
    _auto_save_active_if_needed(pdir)
    acc_status, saved_accounts = agy_accounts.list_accounts(pdir=pdir)
    vpn_state = agy_vpn.load_vpn_state(pdir)
    vpn_rt = agy_vpn.load_vpn_runtime(pdir)
    if port is not None:
        live_rt = agy_vpn.send_proxy_control(port, "/_agy_vpn_status", timeout=0.5, pdir=pdir)
        if isinstance(live_rt, dict) and live_rt.get("supported"):
            vpn_rt = live_rt

    return {
        "proxy_dir": pdir,
        "proxy_running": port is not None,
        "proxy_port": port,
        "proxy_pid": proxy_pid,
        "ca_ready": ca_ready,
        "upstream_ok": up_res.ok,
        "upstream_summary": up_res.summary,
        "vpn_state": vpn_state,
        "vpn_runtime": vpn_rt,
        "app_path": agy_launcher.find_antigravity_app(),
        "app_running": app_running,
        "app_attached": attached,
        "app_pids": pids,
        "service_kind": svc_kind,
        "service_installed": svc_installed,
        "service_enabled": svc_enabled,
        "active_account": acc_status,
        "saved_accounts": saved_accounts,
    }


def enable_proxy_service(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None, launch_app=False):
    """Enable OS auto-start service (if present) and ensure agy-proxy is running."""
    pdir = pdir or _proxy_dir()
    proxy_script = agy_launcher.find_proxy_script(pdir)
    if not proxy_script:
        return False, f"agy_proxy.py not found in {pdir} or {_HERE}.", None

    if not agy_launcher.find_openssl():
        return False, "OpenSSL not found. Install OpenSSL before enabling proxy.", None

    if sys.platform == "darwin":
        uid = os.getuid() if hasattr(os, "getuid") else 0
        fallbacks = _use_fallbacks(preferred_port, pdir)
        for label, fname in (
            ("com.agy-proxy", "com.agy-proxy.plist"),
            ("com.agy-proxy.watchdog", "com.agy-proxy.watchdog.plist"),
        ):
            plist = os.path.expanduser(f"~/Library/LaunchAgents/{fname}")
            disabled_plist = plist + ".disabled"
            if os.path.isfile(disabled_plist) and not os.path.isfile(plist):
                os.replace(disabled_plist, plist)
            if os.path.isfile(plist):
                already_healthy = (
                    agy_launcher.find_healthy_port(preferred_port, pdir, check_fallbacks=fallbacks)
                    if label == "com.agy-proxy"
                    else None
                )
                svc_loaded = (
                    subprocess.run(["launchctl", "print", f"gui/{uid}/{label}"], capture_output=True).returncode == 0
                )
                if not svc_loaded and not (label == "com.agy-proxy" and already_healthy is not None and svc_loaded):
                    if label == "com.agy-proxy" and already_healthy is not None:
                        # Stop orphaned non-launchd proxy before handing ownership to LaunchAgent
                        old_pid = _read_pid_file(os.path.join(pdir, "proxy.pid"))
                        if old_pid:
                            _stop_pid(old_pid)
                    subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", plist], capture_output=True)
                    subprocess.run(["launchctl", "kickstart", "-k", f"gui/{uid}/{label}"], capture_output=True)
                    if label == "com.agy-proxy":
                        wait_until = time.monotonic() + 3.5
                        while time.monotonic() < wait_until:
                            if agy_launcher.find_healthy_port(preferred_port, pdir, check_fallbacks=fallbacks) is not None:
                                break
                            time.sleep(0.15)
    elif sys.platform == "win32":
        startup_lnk = _win_startup_shortcut()
        if os.path.isfile(startup_lnk + ".disabled") and not os.path.isfile(startup_lnk):
            os.replace(startup_lnk + ".disabled", startup_lnk)
    else:
        if shutil.which("systemctl"):
            for unit in ("agy-proxy.service", "agy-proxy-watch.service"):
                svc = os.path.expanduser(f"~/.config/systemd/user/{unit}")
                if os.path.isfile(svc):
                    subprocess.run(["systemctl", "--user", "enable", "--now", unit], capture_output=True)

    port, issue = agy_launcher.start_proxy_if_needed(proxy_script, preferred_port=preferred_port, proxy_dir=pdir)
    if issue is not None:
        return False, issue.problem_en, None

    if launch_app:
        args = types.SimpleNamespace(port=preferred_port, keep=False, lang="en", no_gui=True)
        rc = agy_launcher.run_one_click(args)
        if rc != 0:
            return True, f"Proxy enabled on 127.0.0.1:{port}, but Antigravity launch reported an issue.", port
        return True, f"Proxy enabled on 127.0.0.1:{port} and Antigravity launched.", port

    return True, f"Proxy is enabled and healthy on 127.0.0.1:{port}.", port


def disable_proxy_service(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None):
    """Disable OS auto-start service and stop running agy-proxy + watcher processes."""
    pdir = pdir or _proxy_dir()

    if sys.platform == "darwin":
        uid = os.getuid() if hasattr(os, "getuid") else 0
        for label, fname in (
            ("com.agy-proxy.watchdog", "com.agy-proxy.watchdog.plist"),
            ("com.agy-proxy", "com.agy-proxy.plist"),
        ):
            plist = os.path.expanduser(f"~/Library/LaunchAgents/{fname}")
            disabled_plist = plist + ".disabled"
            subprocess.run(["launchctl", "bootout", f"gui/{uid}/{label}"], capture_output=True)
            if os.path.isfile(plist):
                os.replace(plist, disabled_plist)
    elif sys.platform == "win32":
        startup_lnk = _win_startup_shortcut()
        if os.path.isfile(startup_lnk):
            os.replace(startup_lnk, startup_lnk + ".disabled")
    else:
        if shutil.which("systemctl"):
            for unit in ("agy-proxy-watch.service", "agy-proxy.service"):
                subprocess.run(["systemctl", "--user", "disable", "--now", unit], capture_output=True)

    watch_pid = _read_pid_file(os.path.join(pdir, "watch.pid"))
    if watch_pid:
        _stop_pid(watch_pid)
        try:
            os.remove(os.path.join(pdir, "watch.pid"))
        except OSError:
            pass

    proxy_pid = _read_pid_file(os.path.join(pdir, "proxy.pid"))
    if proxy_pid:
        _stop_pid(proxy_pid)

    xray_pid = _read_pid_file(os.path.join(pdir, "vpn_xray.pid"))
    if xray_pid:
        _stop_pid(xray_pid)
        try:
            os.remove(os.path.join(pdir, "vpn_xray.pid"))
        except OSError:
            pass
    agy_vpn.save_vpn_runtime(agy_vpn.default_vpn_runtime(), pdir=pdir)

    # Also clear stale port/pid files if proxy is no longer responding
    still_up = agy_launcher.find_healthy_port(
        preferred_port, pdir, check_fallbacks=_use_fallbacks(preferred_port, pdir)
    )
    if still_up is None:
        for fname in ("proxy.pid", "proxy.port", "proxy.token"):
            fp = os.path.join(pdir, fname)
            if os.path.isfile(fp):
                try:
                    os.remove(fp)
                except OSError:
                    pass
        return True, "Proxy and background auto-start service disabled."

    return False, f"Proxy is still responding on port {still_up} (started externally)."


# ---------------------------------------------------------------------------
# Terminal Rendering & Interactive Menus
# ---------------------------------------------------------------------------

def _clear_screen():
    if sys.stdout.isatty():
        if sys.platform == "win32":
            os.system("cls")
        else:
            sys.stdout.flush()
            sys.stdout.write("\033[H\033[2J\033[3J\033[H")
            sys.stdout.flush()


def print_status_banner(st, ip_rep=None, update_info=None):
    print(_bold("=" * 64))
    print(_bold(f"  AgyConnect — Control Center (v{agy_version.VERSION})"))
    print(_bold("=" * 64))

    if st["proxy_running"]:
        proxy_txt = _green(f"ACTIVE (127.0.0.1:{st['proxy_port']})")
    else:
        proxy_txt = _red("STOPPED")

    if st["service_enabled"]:
        svc_txt = _green(f"ENABLED ({st['service_kind']})")
    elif st["service_installed"]:
        svc_txt = _yellow(f"DISABLED ({st['service_kind']})")
    else:
        svc_txt = _dim(f"On-demand ({st['service_kind']} not installed)")

    ca_txt = _green("Ready") if st["ca_ready"] else _yellow("Not generated yet")
    up_txt = _green(st["upstream_summary"]) if st["upstream_ok"] else _red(st["upstream_summary"])

    if not st["app_running"]:
        app_txt = _dim("Not running")
    elif st["app_attached"]:
        app_txt = _green("Running (Proxy Attached)")
    else:
        app_txt = _yellow("Running WITHOUT Proxy (re-attach recommended)")

    acc = st["active_account"]
    saved_n = len(st["saved_accounts"])
    if acc["signed_in"]:
        label = acc["email"] or f"fp:{acc['fingerprint'][:10]}"
        prof = f" [{acc['profile_name']}]" if acc["profile_name"] else " [unsaved]"
        acc_txt = _cyan(f"{label}{prof}") + _dim(f" ({saved_n} saved)")
    else:
        acc_txt = _yellow("Not signed in") + _dim(f" ({saved_n} saved)")

    print(f"  Proxy Service : {proxy_txt}")
    print(f"  Auto-Start    : {svc_txt}")
    print(f"  CA Cert       : {ca_txt}")
    print(f"  Upstream      : {up_txt}")
    vpn_state = st.get("vpn_state")
    vpn_rt = st.get("vpn_runtime")
    if isinstance(vpn_state, dict) or isinstance(vpn_rt, dict):
        vpn_state = vpn_state or {}
        vpn_rt = vpn_rt or {}
        v_servers = vpn_state.get("servers") or []
        v_status = vpn_rt.get("status") or ("off" if not vpn_state.get("enabled") else "standby")
        if agy_vpn.maintenance_mode():
            vpn_txt = _yellow(f"{agy_vpn.MAINTENANCE_LABEL} (disabled — Config Checker active)")
        elif vpn_state.get("enabled"):
            v_idx = int(vpn_state.get("active_index") or 0)
            active_srv = v_servers[v_idx] if (0 <= v_idx < len(v_servers)) else {}
            v_name = vpn_rt.get("active_name") or active_srv.get("name") or "Active"
            if v_status == "connected":
                v_cc = vpn_rt.get("active_cc") or active_srv.get("country_code") or "?"
                v_spd_val = vpn_rt.get("active_speed_kbps") or active_srv.get("speed_kbps") or 0.0
                v_spd = agy_vpn.format_speed(v_spd_val)
                v_ms = vpn_rt.get("active_ping_ms") or active_srv.get("ping_ms") or 0
                v_meta = f"{v_spd}, {v_ms}ms" if v_ms else v_spd
                bkp = max(0, len(v_servers) - 1)
                bkp_txt = f" · {bkp} backup(s)" if bkp else ""
                vpn_txt = _green(f"ON — {v_name} ({v_cc}) [{v_meta}]{bkp_txt}")
            elif v_status in ("connecting", "switching"):
                vpn_txt = _yellow(f"CONNECTING ({v_name}...)")
            elif v_status == "degraded":
                vpn_txt = _red("RECONNECTING (servers failed — open [4] to re-scan)")
            else:
                vpn_txt = _yellow(f"ARMED ({len(v_servers)} server(s) — starts with proxy)")
        elif v_servers:
            vpn_txt = _dim(f"OFF ({len(v_servers)} saved server(s) ready — open [4] to turn on)")
        else:
            vpn_txt = _dim("OFF (open [4] for 1-click Built-in VPN)")
        print(f"  Built-in VPN  : {vpn_txt}")
    print(f"  Antigravity   : {app_txt}")
    print(f"  Active Account: {acc_txt}")
    if ip_rep is not None:
        geo = ip_rep.get("geo") or {}
        ip_s = geo.get("ip") or "-"
        cc_s = geo.get("country_code") or "-"
        ag_s = ip_rep.get("antigravity_status") or "-"
        ms_s = f"{ip_rep['google_ms']}ms" if ip_rep.get("google_ms") is not None else "-"
        if ip_rep.get("ok"):
            ip_txt = _green(f"{ip_s} ({cc_s}) — VPN/Route GOOD · Antigravity OK ({ms_s})")
        else:
            reason = ip_rep.get("antigravity_error") or ip_rep.get("google_error") or "check [3]"
            ip_txt = _red(f"{ip_s} ({cc_s}) — VPN/Route NOT GOOD · {ag_s.upper()} ({reason})")
        print(f"  Current IP    : {ip_txt}")
    if update_info and update_info.get("update_available"):
        latest = update_info.get("latest") or "?"
        cmd = update_info.get("update_cmd") or ""
        url = update_info.get("release_url") or ""
        print(_yellow(f"  Update        : New version v{latest} available! (current: v{agy_version.VERSION})"))
        if cmd:
            print(_yellow(f"  How to Update : {cmd}"))
        if url:
            print(_dim(f"  Release Notes : {url}"))
    print("-" * 64)


_DIGIT_TRANS = str.maketrans(
    "\u06f0\u06f1\u06f2\u06f3\u06f4\u06f5\u06f6\u06f7\u06f8\u06f9"
    "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669",
    "01234567890123456789",
)
_BUILTIN_INPUT = input


def _normalize_digits(text):
    return (text or "").translate(_DIGIT_TRANS)


def _prompt(text, normalize_digits=False):
    try:
        if input is _BUILTIN_INPUT and sys.stdin.isatty() and hasattr(sys.stdin, "buffer"):
            sys.stdout.write(text)
            sys.stdout.flush()
            raw = sys.stdin.buffer.readline()
            if not raw:
                print()
                return ""
            enc = getattr(sys.stdin, "encoding", None) or "utf-8"
            val = raw.decode(enc, errors="replace").replace("\ufffd", "").strip()
        else:
            val = input(text).replace("\ufffd", "").strip()
    except UnicodeDecodeError:
        print(_yellow("  Input encoding warning — please type again."))
        return ""
    except (EOFError, KeyboardInterrupt):
        print()
        return ""
    return _normalize_digits(val) if normalize_digits else val


_ORIG_PROMPT = _prompt


def _print_accounts_table(status, items):
    print()
    if not items:
        print(_yellow("  No saved profiles yet."))
        if status["signed_in"]:
            print(f"  Current active login: {status['email'] or '(detected token)'}")
        print()
        return

    print(f"  {'#':<3} {'STATUS':<9} {'PROFILE':<18} {'EMAIL':<28} {'LAST SWITCHED'}")
    print("  " + "-" * 78)
    for idx, it in enumerate(items, 1):
        tag = _green("[ACTIVE]") if it["active"] else "        "
        switched = it["last_switched_at"][:16].replace("T", " ") if it["last_switched_at"] != "-" else "-"
        print(f"  {idx:<3} {tag:<9} {it['name']:<18} {it['email']:<28} {switched}")
    print()


def _pick_account(items, prompt_label):
    raw = _prompt(prompt_label)
    if not raw:
        return None
    norm = _normalize_digits(raw)
    if norm.isdigit():
        idx = int(norm)
        if 1 <= idx <= len(items):
            return items[idx - 1]["name"]
        print(_red("Invalid selection number."))
        return None
    for it in items:
        if it["name"] == raw or it["email"].lower() == raw.lower():
            return it["name"]
    print(_red(f"Profile '{raw}' not found."))
    return None


def resolve_conflicting_unlockers(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None):
    """Automatically disable/remove conflicting agunlocker services on macOS."""
    pdir = pdir or _proxy_dir()
    if sys.platform == "darwin":
        uid = os.getuid() if hasattr(os, "getuid") else 0
        la_dir = os.path.expanduser("~/Library/LaunchAgents")
        for label, plist in (
            ("com.agunlocker.watchdog", "com.agunlocker.watchdog.plist"),
            ("com.agunlocker.proxy", "com.agunlocker.proxy.plist"),
            ("com.agunlocker.env", "com.agunlocker.env.plist"),
        ):
            subprocess.run(["launchctl", "bootout", f"gui/{uid}/{label}"], capture_output=True)
            p = os.path.join(la_dir, plist)
            if os.path.isfile(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
        subprocess.run(["launchctl", "unsetenv", "AG_LS_PROXY"], capture_output=True)
    os.environ.pop("AG_LS_PROXY", None)
    return agy_launcher.check_conflicting_unlockers(preferred_port, pdir).ok


def _run_with_spinner(label, fn):
    """Run `fn()` while showing a live terminal spinner/status line when interactive."""
    is_tty = sys.stdout.isatty()
    if not is_tty:
        return fn()

    stop = threading.Event()
    frames = ("|", "/", "-", "\\")

    def _spin():
        i = 0
        while not stop.is_set():
            sys.stdout.write(f"\r  [{_cyan(frames[i % 4])}] {label}")
            sys.stdout.flush()
            i += 1
            stop.wait(0.12)

    t = threading.Thread(target=_spin, daemon=True)
    t.start()
    try:
        return fn()
    finally:
        stop.set()
        t.join(timeout=0.5)
        if _enable_win_vt():
            sys.stdout.write("\r\033[K")
        else:
            sys.stdout.write("\r" + (" " * (len(label) + 10)) + "\r")
        sys.stdout.flush()


def _write_safe(text):
    """Write to stdout without crashing when the console can't encode a glyph."""
    try:
        sys.stdout.write(text)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, "encoding", None) or "ascii"
        sys.stdout.write(text.encode(enc, errors="replace").decode(enc, errors="replace"))
    sys.stdout.flush()


def _finish_step(ok, text, warn=False):
    mark = _green("✓") if ok else (_yellow("!") if warn else _red("✗"))
    if sys.stdout.isatty():
        if _enable_win_vt():
            _write_safe(f"\r\033[K  [{mark}] {text}\n")
        else:
            _write_safe(f"\r  [{mark}] {text}\n")
    else:
        _write_safe(f"  [{mark}] {text}\n")


def startup_with_checklist(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None, check_ip=True):
    """
    Run startup sequence with a live step-by-step checklist and IP check.
    Returns (ok, message, ip_report_or_none).
    """
    pdir = pdir or _proxy_dir()
    agy_vpn.disable_if_previous_boot(pdir)
    _clear_screen()
    print(_bold("=" * 64))
    print(_bold("  AgyConnect — Starting Up..."))
    print(_bold("=" * 64))

    # 1. Preflight diagnostics & conflict cleanup
    def _step_diag():
        results = agy_launcher.run_diagnostics(preferred_port, pdir, start_if_needed=False)
        for r in results:
            if not r.ok and r.issue and r.issue.code not in ("PROXY_NOT_RUNNING",):
                if r.issue.code == "CONFLICTING_PROXY":
                    if resolve_conflicting_unlockers(preferred_port, pdir):
                        continue
                return False, f"{r.issue.title_en}: {r.issue.problem_en}"
        return True, "Environment & preflight checks OK"

    ok_diag, msg_diag = _run_with_spinner("Checking environment & conflicting proxies...", _step_diag)
    _finish_step(ok_diag, msg_diag)
    if not ok_diag:
        agy_checker.log_kit_event(
            "ERROR", "startup:diag", msg_diag, pdir=pdir,
        )
        return False, msg_diag, None

    # 2. Enable / ensure local proxy service
    ok_px, msg_px, port = _run_with_spinner(
        "Starting local proxy & auto-start service...",
        lambda: enable_proxy_service(preferred_port, pdir=pdir, launch_app=False),
    )
    _finish_step(ok_px, msg_px)
    if not ok_px:
        agy_checker.log_kit_event(
            "ERROR", "startup:proxy", msg_px, pdir=pdir,
        )
        return False, msg_px, None

    # 3. Re-attach Antigravity only if already running without proxy (do not auto-launch)
    def _step_attach():
        pids = agy_launcher._list_antigravity_pids()
        app_running = bool(pids)
        attached = app_running and not bool(agy_launcher.find_unattached_antigravity(pdir))
        if app_running and not attached:
            args = types.SimpleNamespace(port=preferred_port, keep=False, lang="en", no_gui=True)
            rc = agy_launcher.run_one_click(args)
            if rc != 0:
                return False, f"Proxy active on 127.0.0.1:{port}, but failed to attach Antigravity."
            return True, f"Re-attached running Antigravity with proxy (127.0.0.1:{port})."
        if app_running:
            return True, f"Antigravity already attached to proxy (127.0.0.1:{port})."
        return True, f"Proxy ready on 127.0.0.1:{port} (Antigravity not running)."

    ok_att, msg_att = _run_with_spinner("Checking & attaching Antigravity...", _step_attach)
    _finish_step(ok_att, msg_att, warn=(not ok_att))

    # 4. Quick background/startup IP & Antigravity check
    ip_rep = None
    if check_ip:
        def _step_ip():
            try:
                return check_ip_deep(timeout=4.5, pdir=pdir), ""
            except Exception as exc:
                return {
                    "ok": False,
                    "geo": {},
                    "antigravity_status": "error",
                    "antigravity_error": str(exc),
                    "warnings": [str(exc)],
                }, str(exc)

        ip_rep, ip_err = _run_with_spinner("Checking outbound IP, Gemini API & Antigravity...", _step_ip)
        geo = ip_rep.get("geo") or {}
        ip_s = geo.get("ip") or "unknown"
        cc_s = geo.get("country_code") or "?"
        if ip_rep.get("ok"):
            _finish_step(True, f"Exit IP {ip_s} ({cc_s}) — Antigravity & Gemini API reachable")
        else:
            reason = ip_rep.get("antigravity_error") or ip_rep.get("google_error") or ip_err or "warning"
            _finish_step(False, f"Exit IP {ip_s} ({cc_s}) — {reason}", warn=True)

    # 5. Quick ping check on top-5 saved Built-in VPN servers (no speed-test)
    vpn_state_post = agy_vpn.load_vpn_state(pdir)
    saved_servers = vpn_state_post.get("servers") or []
    if agy_vpn.maintenance_mode():
        agy_vpn.disable_for_maintenance(pdir)
        _finish_step(True, f"Built-in VPN {agy_vpn.MAINTENANCE_LABEL} — saved-server ping skipped; scanner still available.")
    elif saved_servers and not vpn_state_post.get("enabled"):
        def _step_vpn_ping():
            return agy_vpn.quick_verify_saved_pool(
                pdir=pdir,
                max_items=5,
                verify_antigravity=False,
                timeout=4.0,
            )

        ping_sum = _run_with_spinner("Ping-testing saved VPN servers (top 5)...", _step_vpn_ping)
        checked = int(ping_sum.get("checked") or 0)
        kept = int(ping_sum.get("kept") or 0)
        removed = int(ping_sum.get("removed") or 0)
        best_ms = int(ping_sum.get("best_ms") or 0)
        if kept > 0:
            ms_note = f" (best {best_ms}ms)" if best_ms > 0 else ""
            rm_note = f" — removed {removed} unreachable" if removed > 0 else ""
            _finish_step(True, f"Saved VPN ping check: {kept}/{checked} server(s) reachable{ms_note}{rm_note}")
            if removed > 0:
                msg_att += f"\n  WARN:Saved VPN ping check: {kept}/{checked} reachable ({removed} unreachable removed)."
        elif checked > 0:
            _finish_step(
                False,
                f"Saved VPN servers unreachable (0/{checked} responded to ping) — open [4] to scan fresh configs.",
                warn=True,
            )
            msg_att += f"\n  WARN:Saved VPN servers failed ping check (0/{checked} reachable) — open [4] to scan fresh configs."

    time.sleep(0.35 if sys.stdout.isatty() else 0)
    return ok_att, msg_att, ip_rep


def auto_startup_connect(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None):
    """
    Automatically run preflight diagnostics, enable proxy/service, and
    launch or re-attach Antigravity if it is closed or running unproxied.
    Returns (ok, message).
    """
    pdir = pdir or _proxy_dir()
    results = agy_launcher.run_diagnostics(preferred_port, pdir, start_if_needed=False)
    for r in results:
        if not r.ok and r.issue and r.issue.code not in ("PROXY_NOT_RUNNING",):
            if r.issue.code == "CONFLICTING_PROXY":
                if resolve_conflicting_unlockers(preferred_port, pdir):
                    continue
            return False, f"{r.issue.title_en}: {r.issue.problem_en}"

    ok, msg, port = enable_proxy_service(preferred_port, pdir=pdir, launch_app=False)
    if not ok:
        return False, msg

    pids = agy_launcher._list_antigravity_pids()
    app_running = bool(pids)
    attached = app_running and not bool(agy_launcher.find_unattached_antigravity(pdir))

    if app_running and not attached:
        args = types.SimpleNamespace(port=preferred_port, keep=False, lang="en", no_gui=True)
        rc = agy_launcher.run_one_click(args)
        if rc != 0:
            return False, f"Proxy active on 127.0.0.1:{port}, but failed to attach Antigravity."
        return True, f"Proxy active (127.0.0.1:{port}). Re-attached running Antigravity with proxy."

    if not app_running:
        return True, f"All checks OK. Proxy active (127.0.0.1:{port})."

    return True, f"All checks OK. Proxy active (127.0.0.1:{port}) & Antigravity attached."


def launch_antigravity_with_proxy(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None):
    """
    Ensure local proxy is active and launch (or restart & attach) Antigravity.
    Returns (ok, message).
    """
    pdir = pdir or _proxy_dir()
    app_path = agy_launcher.find_antigravity_app()
    if not app_path:
        return False, "Antigravity app not found. Install Antigravity or set AGY_APP_PATH."

    was_running = bool(agy_launcher._list_antigravity_pids())

    results = agy_launcher.run_diagnostics(preferred_port, pdir, start_if_needed=False)
    for r in results:
        if not r.ok and r.issue and r.issue.code not in ("PROXY_NOT_RUNNING",):
            if r.issue.code == "CONFLICTING_PROXY":
                if resolve_conflicting_unlockers(preferred_port, pdir):
                    continue
            return False, f"{r.issue.title_en}: {r.issue.problem_en}"

    ok, msg, port = enable_proxy_service(preferred_port, pdir=pdir, launch_app=False)
    if not ok:
        return False, msg

    args = types.SimpleNamespace(port=preferred_port, keep=False, lang="en", no_gui=True)
    rc = agy_launcher.run_one_click(args)
    if rc != 0:
        return False, f"Proxy active on 127.0.0.1:{port}, but failed to launch Antigravity."

    if was_running:
        return True, f"Antigravity restarted & attached to proxy (127.0.0.1:{port})."
    return True, f"Antigravity launched with proxy (127.0.0.1:{port})."


def _auto_save_active_if_needed(pdir):
    """Automatically snapshot and sync any active Antigravity account."""
    try:
        return agy_accounts.auto_save_active_account(pdir=pdir)
    except Exception:
        return None


def account_switcher_menu(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None):
    pdir = pdir or _proxy_dir()
    notice = ""
    while True:
        _auto_save_active_if_needed(pdir)
        _clear_screen()
        st = collect_system_status(preferred_port, pdir)
        print_status_banner(st)
        print(_bold("  Account Switcher") + _dim("  (manual local switch — zero ban risk)"))

        rep = agy_accounts.doctor_accounts(pdir=pdir)
        if rep.get("conflict"):
            print(_yellow(f"  Warning: store identity conflict detected ({', '.join(rep['unique_emails'])})."))

        items = st["saved_accounts"]
        _print_accounts_table(st["active_account"], items)
        if notice:
            print(f"  {notice}\n")
            notice = ""

        if items:
            print(f"  [1-{len(items)}] Switch to account   [a] Add new   [d] Delete   [0] Back")
        else:
            print("  [a] Add new account   [0] Back")
        print()

        choice = _prompt("  Select: ", normalize_digits=True).lower()
        if choice in ("0", "q", "b"):
            return

        if choice.isdigit() and items:
            idx = int(choice)
            if 1 <= idx <= len(items):
                target = items[idx - 1]["name"]
                attach = st["proxy_running"] or st["service_enabled"]
                print(_cyan(f"  Switching to '{target}'..."))
                try:
                    res = agy_accounts.switch_account(
                        target,
                        restart=True,
                        attach_proxy=attach,
                        pdir=pdir,
                    )
                    prof = res["profile"]
                    msg = f"Switched to '{prof['name']}' ({prof.get('email') or 'verified'})."
                    if res.get("launch_warning"):
                        msg += f" ({res['launch_warning']})"
                    notice = _green(msg)
                except agy_accounts.AccountSwitcherError as exc:
                    notice = _red(f"Error: {exc}")
                continue
            notice = _red("Invalid account number.")
            continue

        if choice in ("a", "+"):
            attach = st["proxy_running"] or st["service_enabled"]
            print()
            print("  Opening Antigravity signed out (current account is safely snapshotted).")
            try:
                info = agy_accounts.begin_add_account(pdir=pdir, attach_proxy=attach)
                if info.get("launch_warning"):
                    print(_yellow(f"  Notice: {info['launch_warning']}"))
                print(_cyan("  Sign into your new Google account in Antigravity."))
                ans = _prompt("  Press Enter once signed in (or 'c' to cancel): ").lower()
                if ans in ("c", "cancel", "abort"):
                    agy_accounts.cancel_add_account(pdir=pdir, attach_proxy=attach, restart=True)
                    notice = _yellow("Cancelled. Previous account restored.")
                else:
                    live = agy_accounts.capture_live_state()
                    if not agy_accounts._has_session_credentials(live):
                        agy_accounts.cancel_add_account(pdir=pdir, attach_proxy=attach, restart=True)
                        notice = _yellow("No new login detected; previous account restored.")
                    else:
                        default_name = agy_accounts.sanitize_profile_name(live.get("email", "")) or "new-account"
                        pname = _prompt(f"  Profile name [{default_name}]: ") or default_name
                        prof = agy_accounts.finish_add_account(name=pname, pdir=pdir)
                        notice = _green(f"Added '{prof['name']}' ({prof.get('email') or 'token'}).")
            except KeyboardInterrupt:
                print(_yellow("\n  Interrupted; restoring previous account..."))
                try:
                    agy_accounts.cancel_add_account(pdir=pdir, attach_proxy=attach, restart=True)
                    notice = _yellow("Previous account restored.")
                except Exception as exc:
                    notice = _red(f"Restore failed: {exc}")
            except agy_accounts.AccountSwitcherError as exc:
                notice = _red(f"Error: {exc}")
            continue

        if choice == "d" and items:
            target = _pick_account(items, "  Account # or name to delete: ")
            if not target:
                notice = _yellow("Cancelled delete.")
                continue
            confirm = _prompt(f"  Delete '{target}'? [y/N]: ").lower()
            if confirm in ("y", "yes"):
                try:
                    agy_accounts.delete_account(target, pdir=pdir)
                    notice = _green(f"Deleted '{target}'.")
                except agy_accounts.AccountSwitcherError as exc:
                    notice = _red(f"Error: {exc}")
            continue

        notice = _yellow("Unknown option.")


_IP_PROVIDERS = (
    "https://ipwho.is/",
    "https://ipinfo.io/json",
)
_IPV4_PROBE = "https://api4.ipify.org?format=json"
_UNSUPPORTED_COUNTRIES = agy_checker.UNSUPPORTED_COUNTRIES
_DATACENTER_HINTS = (
    "leaseweb", "hetzner", "digitalocean", "ovh", "vultr", "contabo",
    "linode", "akamai", "aws", "amazon", "google cloud", "azure", "choopa",
)


def _fetch_json(url, timeout, ctx):
    req = urllib.request.Request(url, headers={"User-Agent": "AgyConnect/1.0"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def check_ip_status(timeout=5.0):
    """
    Lightweight outbound IP, country, ISP, and Google reachability check.
    Kept compatible for direct urlopen callers; CLI & panel use check_ip_deep().
    """
    geo = {}
    geo_err = None
    ctx = ssl.create_default_context()
    for url in _IP_PROVIDERS:
        try:
            data = _fetch_json(url, timeout, ctx)
            if isinstance(data, dict) and data.get("ip"):
                country_code = (data.get("country_code") or data.get("country") or "").upper()
                country_name = data.get("country") if data.get("country_code") else country_code
                conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
                isp = conn.get("isp") or conn.get("org") or data.get("org") or "-"
                geo = {
                    "ip": data.get("ip", "-"),
                    "country_code": country_code or "-",
                    "country": country_name or "-",
                    "city": data.get("city") or "-",
                    "isp": isp,
                }
                geo_err = None
                break
        except Exception as exc:
            geo_err = str(exc)

    ipv4 = None
    try:
        v4_data = _fetch_json(_IPV4_PROBE, timeout, ctx)
        if isinstance(v4_data, dict) and v4_data.get("ip"):
            ipv4 = v4_data["ip"]
    except Exception:
        pass

    google_ok = False
    google_ms = None
    google_err = None
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(
            urllib.request.Request(
                "https://daily-cloudcode-pa.googleapis.com/",
                method="HEAD",
                headers={"User-Agent": "AgyConnect/1.0"},
            ),
            timeout=timeout,
            context=ctx,
        ) as resp:
            _ = resp.status
        google_ms = int((time.monotonic() - t0) * 1000)
        google_ok = True
    except urllib.error.HTTPError:
        google_ms = int((time.monotonic() - t0) * 1000)
        google_ok = True
    except Exception as exc:
        google_err = str(exc)

    cc = geo.get("country_code", "")
    isp_lower = (geo.get("isp") or "").lower()
    is_dc = any(h in isp_lower for h in _DATACENTER_HINTS)
    is_ipv6 = ":" in (geo.get("ip") or "")

    warnings = []
    if not geo:
        warnings.append(f"Could not detect public IP ({geo_err or 'network error'}).")
    elif cc in _UNSUPPORTED_COUNTRIES:
        warnings.append(f"Exit IP country ({cc}) is restricted/unsupported — switch to a clean VPN server.")
    if not google_ok:
        warnings.append(f"Google endpoint unreachable ({google_err or 'timeout'}) — try another VPN server.")
    elif google_ms is not None and google_ms > 1000:
        warnings.append(f"High latency to Google ({google_ms} ms) — VPN server is slow or overloaded.")
    if is_dc or is_ipv6:
        warnings.append(
            "Datacenter/IPv6 exit detected — Google Geo-IP may reject or mislocate this server "
            "(if you see 'User location is not supported', switch VPN server/location)."
        )

    return {
        "ok": bool(geo) and google_ok and (cc not in _UNSUPPORTED_COUNTRIES),
        "geo": geo,
        "ipv4": ipv4,
        "geo_error": geo_err,
        "google_ok": google_ok,
        "google_ms": google_ms,
        "google_error": google_err,
        "warnings": warnings,
    }


def _detect_external_system_proxy(pdir=None):
    """Return an active OS/env HTTP(S) or SOCKS proxy if it is NOT our own agy-proxy."""
    pdir = pdir or _proxy_dir()
    own_ports = {agy_launcher.DEFAULT_PORT} | set(agy_launcher.FALLBACK_PORTS)
    pf = agy_launcher.read_port_file(pdir)
    if pf:
        own_ports.add(pf)
    try:
        proxies = urllib.request.getproxies()
    except Exception:
        return None
    for key in ("https", "http", "all"):
        raw = (proxies.get(key) or "").strip()
        if not raw:
            continue
        norm = raw if "://" in raw else f"http://{raw}"
        try:
            u = urllib.parse.urlsplit(norm)
            host = (u.hostname or "").strip("[]").lower()
            scheme = (u.scheme or "").lower()
            if not host or scheme not in ("http", "https", "socks5", "socks5h", "socks4", "socks4a"):
                continue
            port = u.port or (443 if scheme == "https" else (1080 if scheme.startswith("socks") else 80))
            if host in ("127.0.0.1", "localhost", "::1") and port in own_ports:
                continue
            with socket.create_connection((u.hostname, port), timeout=0.35):
                return norm
        except Exception:
            continue
    return None


def check_ip_deep(proxy_url=None, timeout=8.0, check_browser=False, pdir=None):
    """
    Comprehensive check of outbound IP (direct/TUN, OS system proxy, AGY_UPSTREAM_PROXY, Built-in VPN, or --proxy):
    - Exit IP, IPv4, Country, City, ISP, Datacenter/IPv6 classification
    - Gemini API reachability (400 vs 403) + latency
    - Antigravity 4-endpoint probe (401/200 vs 403)
    - Optional Chromium CDP region check for AI Studio & Gemini Web
    """
    pdir = pdir or _proxy_dir()
    explicit_up = (os.environ.get("AGY_UPSTREAM_PROXY") or "").strip() or None
    builtin_up = None if (proxy_url or explicit_up) else agy_vpn.get_active_proxy_url(pdir)
    sys_up = None if (proxy_url or explicit_up or builtin_up) else _detect_external_system_proxy(pdir)
    eff_proxy = proxy_url or explicit_up or builtin_up or sys_up or None
    route_label = eff_proxy or "direct"
    if builtin_up and not proxy_url and not explicit_up:
        rt = agy_vpn.load_vpn_runtime(pdir)
        v_name = rt.get("active_name") or "Built-in VPN"
        v_cc = rt.get("active_cc") or "?"
        route_label = f"Built-in VPN: {v_name} ({v_cc}) via {builtin_up}"
    elif sys_up and not proxy_url and not explicit_up:
        route_label = f"System Proxy ({sys_up})"

    br_sess = None
    br_cookies = None
    if check_browser:
        if not eff_proxy:
            raise agy_checker.CheckerError(
                "Browser region check requires --proxy (e.g. socks5://127.0.0.1:10808) or AGY_UPSTREAM_PROXY."
            )
        br_cookies = agy_browser_region.restore_browser_cookies(pdir)
        br_sess = agy_browser_region.BrowserSession(headless=True, url="about:blank", pdir=pdir).start()

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            f_reach = ex.submit(agy_checker.probe_reach, eff_proxy, timeout=timeout)
            f_ag = ex.submit(agy_checker.probe_antigravity, eff_proxy, timeout=timeout)
            f_geo = ex.submit(agy_checker.probe_geo, eff_proxy, timeout=min(timeout, 6.0))
            r_status, ms, r_err = f_reach.result()
            ag_status, ag_err = f_ag.result()
            ginfo = f_geo.result()
        geo = ginfo.get("geo") or {}

        studio_st = ""
        gemini_st = ""
        if br_sess is not None and br_cookies is not None:
            reg = br_sess.check_region(eff_proxy, br_cookies)
            studio_st = reg["studio"]
            gemini_st = reg["gemini"]
    finally:
        if br_sess is not None:
            br_sess.close()

    cc = geo.get("country_code", "")
    warnings = []
    if not geo:
        warnings.append(f"Could not detect public IP ({ginfo.get('geo_error') or 'network error'}).")
    elif ginfo.get("is_restricted"):
        warnings.append(f"Exit IP country ({cc}) is restricted/unsupported — switch to a clean VPN server.")
    if r_status != "ok":
        warnings.append(f"Gemini API probe failed ({r_err or r_status}).")
    elif ms > 1000:
        warnings.append(f"High latency to Google ({ms} ms) — connection is slow.")
    if ag_status != "ok":
        warnings.append(f"Antigravity endpoint check {ag_status}: {ag_err}")
    if ginfo.get("is_datacenter") or ginfo.get("is_ipv6"):
        warnings.append(
            "Datacenter/IPv6 exit detected — Google Geo-IP may reject or mislocate this server."
        )
    if studio_st == "blocked" or gemini_st == "blocked":
        warnings.append("Google region wall detected in signed-in browser check.")

    ok = (
        r_status == "ok"
        and ag_status == "ok"
        and not ginfo.get("is_restricted")
        and studio_st != "blocked"
        and gemini_st != "blocked"
    )
    return {
        "ok": ok,
        "proxy_used": route_label,
        "geo": geo,
        "ipv4": ginfo.get("ipv4") or None,
        "geo_error": ginfo.get("geo_error") or None,
        "google_ok": (r_status == "ok"),
        "google_ms": ms if r_status != "error" else None,
        "google_error": r_err or None,
        "reach_status": r_status,
        "antigravity_status": ag_status,
        "antigravity_error": ag_err,
        "studio_status": studio_st,
        "gemini_status": gemini_st,
        "warnings": warnings,
    }


def _print_ip_report(rep):
    print()
    print(_bold("  IP & Google / Antigravity Connection Check"))
    print("  " + "-" * 58)
    if rep.get("proxy_used"):
        print(f"  Route      : {_dim(rep['proxy_used'])}")
    geo = rep.get("geo") or {}
    if geo:
        print(f"  Exit IP    : {_cyan(geo['ip'])}")
        if rep.get("ipv4") and rep["ipv4"] != geo["ip"]:
            print(f"  Exit IPv4  : {_cyan(rep['ipv4'])}")
        print(f"  Location   : {geo['country']} ({geo['country_code']}), {geo['city']}")
        print(f"  ISP / Org  : {geo['isp']}")
    else:
        print(f"  Exit IP    : {_red('Failed')} ({rep.get('geo_error') or 'unknown error'})")

    if rep["google_ok"]:
        lat = f"{rep['google_ms']} ms" if rep.get("google_ms") is not None else "-"
        print(f"  Gemini API : {_green('Reachable (HTTP 400)')} ({lat})")
    else:
        print(f"  Gemini API : {_red('Failed')} ({rep.get('google_error') or 'timeout'})")

    ag_st = rep.get("antigravity_status")
    if ag_st:
        if ag_st == "ok":
            print(f"  Antigravity: {_green('OK (all 4 endpoints)')}")
        elif ag_st == "blocked":
            print(f"  Antigravity: {_red('BLOCKED (HTTP 403)')} — {rep.get('antigravity_error', '')}")
        else:
            print(f"  Antigravity: {_yellow('Error')} — {rep.get('antigravity_error', '')}")

    if rep.get("studio_status"):
        st_s = rep["studio_status"]
        col = _green if st_s == "ok" else _red
        print(f"  AI Studio  : {col(st_s.upper())}")
    if rep.get("gemini_status"):
        gm_s = rep["gemini_status"]
        col = _green if gm_s == "ok" else _red
        print(f"  Gemini Web : {col(gm_s.upper())}")

    if rep["ok"] and not rep["warnings"]:
        print(f"  Verdict    : {_green('OK — Exit IP looks healthy for Antigravity & Gemini.')}")
    else:
        for w in rep["warnings"]:
            print(f"  Warning    : {_yellow(w)}")
    print()


def _format_status_badge(status, width=0):
    label = (status or "error").upper()
    if label == "REACHABLE":
        label = "REACH"
    if width:
        label = f"{label:<{width}}"
    if status == "ok":
        return _green(label)
    if status == "reachable":
        return _cyan(label)
    if status == "blocked":
        return _red(label)
    return _yellow(label)


def _print_scan_results(results, only_ok=False):
    rows = [r for r in results if r.status in ("ok", "reachable")] if only_ok else list(results)
    print()
    if not rows:
        print(_yellow("  No matching results."))
        print()
        return
    print(f"  {'#':<3} {'STATUS':<8} {'PING':<6} {'SPEED':<10} {'AGY':<6} {'GEM':<6} {'STU':<6} {'CC':<4} {'NAME / IP':<24} {'DETAIL'}")
    print("  " + "-" * 102)
    for i, r in enumerate(rows, 1):
        ms_txt = f"{r.ms}ms" if r.ms > 0 else "-"
        spd_val = float(getattr(r, "speed_kbps", 0.0) or 0.0)
        spd_txt = agy_vpn.format_speed(spd_val) if spd_val > 0 else "-"
        agy_txt = r.antigravity or "-"
        gem_txt = r.gemini or "-"
        stu_txt = r.studio or "-"
        cc_txt = r.country_code or "-"
        label = (r.name or r.ip or "-")[:23]
        detail = r.err if r.err else (f"{r.ip} ({r.isp[:22]})" if r.ip else "")
        if r.is_datacenter and not r.err:
            detail += " [DC]"
        print(
            f"  {i:<3} {_format_status_badge(r.status, width=8)} {ms_txt:<6} {spd_txt:<10} "
            f"{agy_txt:<6} {gem_txt:<6} {stu_txt:<6} {cc_txt:<4} {label:<24} {detail}"
        )
    ok_n = sum(1 for r in results if r.status in ("ok", "reachable"))
    blk_n = sum(1 for r in results if r.status == "blocked")
    err_n = sum(1 for r in results if r.status == "error")
    print("  " + "-" * 102)
    print(f"  Summary: {_green(str(ok_n) + ' healthy')} | {_red(str(blk_n) + ' blocked')} | {_yellow(str(err_n) + ' error')} (total {len(results)})")
    print()


def _benchmark_scan_results(
    results,
    *,
    base_text="",
    anti_dpi=False,
    top_n=agy_vpn.DEFAULT_TOP_SPEED_COUNT,
    pdir=None,
):
    """Automatically speed-test the top `top_n` lowest-ping healthy scan results and sort them."""
    healthy = [r for r in (results or []) if r.status in ("ok", "reachable")]
    if not healthy:
        return list(results or [])
    top_count = min(len(healthy), max(1, int(top_n)))
    print()
    print(_cyan(f"  Speed-testing top {top_count} lowest-ping healthy server(s)..."))

    def _on_prog(done, tot, r, err_txt):
        spd_val = float(getattr(r, "speed_kbps", 0.0) or 0.0)
        spd_s = agy_vpn.format_speed(spd_val)
        ms_s = f"{r.ms}ms" if r.ms > 0 else "-"
        cc_s = r.country_code or "-"
        name_s = (r.name or "-")[:26]
        if spd_val > 0:
            badge = _green("FAST" if spd_val >= 2000 else "OK  ")
            extra = f" — {spd_s} ({ms_s})"
        else:
            badge = _yellow("SLOW")
            extra = f" ({err_txt or 'speed unavailable'}, ping {ms_s})"
        print(f"  [{done}/{tot}] {badge} {cc_s:<4} {name_s:<26}{extra}", flush=True)

    return agy_vpn.apply_speed_test_to_results(
        results,
        top_n=top_n,
        base_text=base_text,
        anti_dpi=anti_dpi,
        pdir=pdir,
        progress_cb=_on_prog,
    )


def _report_error(context, en_msg, detail_msg="", exc=None, pdir=None):
    """Log error + traceback to agy-kit.log and return formatted notice."""
    extra_msg = detail_msg if detail_msg and detail_msg != en_msg else ""
    log_path = agy_checker.log_kit_event("ERROR", context, en_msg, extra_msg=extra_msg, exc=exc, pdir=pdir)
    detail = f" ({exc})" if exc else ""
    msg = f"{_red('Error:')} {en_msg}{detail}"
    if log_path:
        msg += f"\n  {_dim('Log:')} {log_path}"
    return msg


def _interactive_install_xray(pdir, auto=False):
    up = (os.environ.get("AGY_UPSTREAM_PROXY") or "").strip() or None
    if auto:
        print(_cyan("  Xray-core is not installed — downloading automatically for V2Ray config testing..."))
    else:
        print(_cyan("  Downloading latest Xray-core release into ~/.config/agy-proxy/bin ..."))
        if not up:
            up = _prompt("  Optional proxy for GitHub download (Enter for direct): ").strip() or None
    try:
        path = _run_with_spinner(
            "Downloading Xray-core from GitHub Releases...",
            lambda: agy_checker.install_xray(pdir=pdir, proxy_url=up),
        )
        _finish_step(True, f"Xray-core installed at {path}")
        return True, _green(f"Installed xray at {path}")
    except Exception as exc:
        _finish_step(False, f"Auto-download failed: {exc}", warn=True)
        if auto and not up:
            retry_up = _prompt("  GitHub may be blocked. Enter proxy URL to retry (e.g. socks5://127.0.0.1:10808) or Enter to skip: ").strip()
            if retry_up:
                try:
                    path = _run_with_spinner(
                        f"Downloading Xray-core via {retry_up}...",
                        lambda: agy_checker.install_xray(pdir=pdir, proxy_url=retry_up),
                    )
                    _finish_step(True, f"Xray-core installed at {path}")
                    return True, _green(f"Installed xray at {path}")
                except Exception as exc2:
                    return False, _report_error(
                        "install-xray",
                        "Failed to download Xray-core via proxy.",
                        exc=exc2,
                        pdir=pdir,
                    )
        return False, _report_error(
            "install-xray",
            "Failed to download Xray-core from GitHub.",
            exc=exc,
            pdir=pdir,
        )


MAX_CONFIG_IMPORT_BYTES = 5 * 1024 * 1024


def _read_text_file_safely(path, max_bytes=MAX_CONFIG_IMPORT_BYTES):
    """Read a config file with a size guard to avoid UI/OOM crashes."""
    raw_path = (path or "").strip().strip('"').strip("'")
    if not raw_path:
        raise ValueError("No file path was provided.")
    full = os.path.abspath(os.path.expanduser(raw_path))
    if not os.path.isfile(full):
        raise FileNotFoundError(f"File not found: {full}")
    try:
        size = os.path.getsize(full)
    except OSError as exc:
        raise OSError(f"Could not read file: {exc}") from exc
    if size > int(max_bytes):
        raise ValueError(
            f"File is too large ({size / 1024 / 1024:.1f} MB). "
            f"Maximum supported size is {int(max_bytes) / 1024 / 1024:.0f} MB."
        )
    with open(full, encoding="utf-8", errors="replace") as fh:
        return full, fh.read()


def _merge_configs_into_file(source_path, target_path, pdir=None):
    """Import valid links from `source_path` into configs.txt (deduplicated).

    Returns ``(added_count, message, target_path)``.
    """
    src, text = _read_text_file_safely(source_path)
    links = agy_checker.extract_links(text, allow_bare_ips=True)
    if not links:
        return 0, f"No valid V2Ray/proxy links found in {src}.", target_path

    agy_checker.ensure_configs_file(target_path)
    existing = ""
    try:
        with open(target_path, encoding="utf-8", errors="replace") as fh:
            existing = fh.read()
    except OSError:
        existing = ""
    seen = {ln.split("#", 1)[0] for ln in agy_checker.extract_links(existing, allow_bare_ips=True)}
    added = []
    for ln in links:
        key = ln.split("#", 1)[0]
        if key in seen:
            continue
        seen.add(key)
        added.append(ln)

    if not added:
        return 0, f"No new configs to import (all {len(links)} already exist in configs.txt).", target_path

    try:
        with open(target_path, "a", encoding="utf-8") as fh:
            fh.write(f"\n# Imported from {os.path.basename(src)}\n")
            fh.write("\n".join(added))
            fh.write("\n")
    except OSError as exc:
        raise OSError(f"Could not write to configs.txt: {exc}") from exc
    return len(added), f"Imported {len(added)} new config(s) into {target_path}.", target_path


def _kit_dir_candidates(pdir):
    """Return ordered kit directories (cwd if kit, plus saved kit_dir.txt if valid)."""
    kit_markers = ("Start-Mac.command", "Start-Linux.sh", "Start-Windows.bat", "configs.txt")
    dirs = []
    cwd = os.getcwd()
    if any(os.path.exists(os.path.join(cwd, m)) for m in kit_markers):
        dirs.append(os.path.abspath(cwd))
    kit_txt = os.path.join(pdir, "kit_dir.txt")
    if os.path.isfile(kit_txt):
        try:
            saved = open(kit_txt, encoding="utf-8").read().strip()
            if saved and os.path.isdir(saved):
                abs_saved = os.path.abspath(saved)
                if abs_saved not in dirs and any(os.path.exists(os.path.join(abs_saved, m)) for m in kit_markers):
                    dirs.append(abs_saved)
        except OSError:
            pass
    return dirs


def _resolve_configs_file(pdir):
    """Ensure configs.txt exists and return (active_configs_path, count, all_paths)."""
    pdir_cfg = agy_checker.ensure_configs_file(os.path.join(pdir, "configs.txt"))
    paths = []
    for kdir in _kit_dir_candidates(pdir):
        k_cfg = os.path.join(kdir, "configs.txt")
        agy_checker.ensure_configs_file(k_cfg)
        if os.path.abspath(k_cfg) not in [os.path.abspath(x) for x in paths]:
            paths.append(k_cfg)
    if os.path.abspath(pdir_cfg) not in [os.path.abspath(x) for x in paths]:
        paths.append(pdir_cfg)

    for p in paths:
        cnt = agy_checker.count_configs_in_file(p, allow_bare_ips=True)
        if cnt > 0:
            return p, cnt, paths
    primary = paths[0] if paths else pdir_cfg
    return primary, 0, paths


def _save_healthy_configs(results, active_cfg_path, pdir):
    """Automatically save healthy links to healthy_configs.txt beside configs.txt and in pdir."""
    healthy = [r for r in results if r.status in ("ok", "reachable")]
    if not healthy:
        return []
    content = agy_checker.export_results(results, fmt="links", only_ok=True)
    targets = [os.path.join(pdir, "healthy_configs.txt")]
    if active_cfg_path:
        beside = os.path.join(os.path.dirname(os.path.abspath(active_cfg_path)), "healthy_configs.txt")
        if os.path.abspath(beside) != os.path.abspath(targets[0]):
            targets.insert(0, beside)
    saved = []
    for path in targets:
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            saved.append(path)
        except OSError:
            pass
    return saved


def _resolve_healthy_file(pdir):
    """Find healthy_configs.txt in cwd/kit dir or pdir and return (path, count)."""
    candidates = []
    for kdir in _kit_dir_candidates(pdir):
        cand = os.path.join(kdir, "healthy_configs.txt")
        if os.path.abspath(cand) not in [os.path.abspath(x) for x in candidates]:
            candidates.append(cand)
    p_healthy = os.path.join(pdir, "healthy_configs.txt")
    if os.path.abspath(p_healthy) not in [os.path.abspath(x) for x in candidates]:
        candidates.append(p_healthy)
    for path in candidates:
        if os.path.isfile(path):
            cnt = agy_checker.count_configs_in_file(path, allow_bare_ips=False)
            if cnt > 0:
                return path, cnt
    return (candidates[0] if candidates else p_healthy), 0


def _print_vpn_pool_table(servers, active_index=0, enabled=True):
    print()
    if not servers:
        print(_yellow("  No servers in Built-in VPN pool yet."))
        print()
        return
    print(f"  {'#':<3} {'ROLE':<11} {'CC':<4} {'PING':<7} {'SPEED':<11} {'PROTO':<7} {'NAME'}")
    print("  " + "-" * 74)
    backup_num = 0
    for idx, srv in enumerate(servers):
        if idx == active_index and enabled:
            role = _green("[ACTIVE]")
            role_pad = 11 + (len(role) - len("[ACTIVE]"))
        elif idx == active_index:
            role = _cyan("[STANDBY]")
            role_pad = 11 + (len(role) - len("[STANDBY]"))
        else:
            backup_num += 1
            role = _dim(f"Backup {backup_num}")
            role_pad = 11 + (len(role) - len(f"Backup {backup_num}"))
        cc = (srv.get("country_code") or "-")[:3]
        ms_val = int(srv.get("ping_ms") or 0)
        ping_s = f"{ms_val}ms" if ms_val > 0 else "-"
        spd_s = agy_vpn.format_speed(srv.get("speed_kbps"))
        proto = (srv.get("protocol") or "-")[:6]
        name = (srv.get("name") or srv.get("ip") or "-")[:28]
        print(f"  {idx + 1:<3} {role:<{role_pad}} {cc:<4} {ping_s:<7} {spd_s:<11} {proto:<7} {name}")
    print()


def _activate_builtin_vpn_from_candidates(
    candidates,
    preferred_port,
    pdir,
    *,
    base_text="",
    anti_dpi=False,
    top_n=agy_vpn.DEFAULT_TOP_SPEED_COUNT,
    verify_antigravity=False,
    force_benchmark=False,
    pause=True,
):
    """Speed-test top candidates (if not already tested), display ranked table, and activate Built-in VPN."""
    if agy_vpn.maintenance_mode():
        return False, _yellow(f"Built-in VPN {agy_vpn.MAINTENANCE_LABEL} — {agy_vpn.MAINTENANCE_MESSAGE_EN}"), None
    if not candidates:
        return False, _yellow("No healthy servers available to activate."), None

    already_tested = (
        not force_benchmark
        and any(
            float((c.get("speed_kbps") if isinstance(c, dict) else getattr(c, "speed_kbps", 0.0)) or 0.0) > 0
            for c in candidates[:max(1, int(top_n))]
        )
    )

    if already_tested:
        ranked = []
        seen = set()
        for c in candidates:
            entry = dict(c) if isinstance(c, dict) else agy_vpn.result_to_server_entry(c)
            lnk = entry.get("link") or ""
            if not lnk or lnk in seen:
                continue
            seen.add(lnk)
            ranked.append(entry)
            if len(ranked) >= agy_vpn.DEFAULT_MAX_POOL:
                break
    else:
        top_count = min(len(candidates), max(1, int(top_n)))
        print()
        print(_cyan(f"  Speed-testing top {top_count} server(s) sequentially for best throughput..."))

        def _on_speed(done, tot, entry):
            spd_s = agy_vpn.format_speed(entry.get("speed_kbps"))
            ms_val = int(entry.get("ping_ms") or 0)
            ms_s = f"{ms_val}ms" if ms_val > 0 else "-"
            cc_s = entry.get("country_code") or "-"
            name_s = (entry.get("name") or "-")[:28]
            if entry.get("status") in ("ok", "reachable"):
                badge = _green("FAST" if float(entry.get("speed_kbps") or 0) >= 2000 else "OK  ")
                extra = f" — {spd_s} ({ms_s})"
            else:
                badge = _red("FAIL")
                extra = f" ({entry.get('last_error') or 'error'})"
            print(f"  [{done}/{tot}] {badge} {cc_s:<4} {name_s:<28}{extra}")

        ranked = agy_vpn.benchmark_top_servers(
            candidates,
            top_n=top_n,
            base_text=base_text,
            anti_dpi=anti_dpi,
            verify_antigravity=verify_antigravity,
            pdir=pdir,
            progress_cb=_on_speed,
        )
    if not ranked:
        return False, _red("None of the candidate servers passed the speed/health check."), None

    _print_vpn_pool_table(ranked, active_index=0, enabled=True)

    ok_act, msg_act, _rt = _run_with_spinner(
        "Connecting Built-in VPN onto Antigravity proxy port...",
        lambda: agy_vpn.activate_vpn_pool(
            ranked,
            pdir=pdir,
            preferred_port=preferred_port,
            base_text=base_text,
            anti_dpi=anti_dpi,
        ),
    )
    _finish_step(ok_act, msg_act)
    if not ok_act:
        if pause:
            _prompt(_dim("  Press Enter to continue..."))
        return False, _red(msg_act), None

    new_rep = None
    try:
        new_rep = _run_with_spinner(
            "Verifying exit IP & Antigravity endpoints through Built-in VPN...",
            lambda: check_ip_deep(timeout=6.0, pdir=pdir),
        )
        geo = new_rep.get("geo") or {}
        ip_s = geo.get("ip") or "-"
        cc_s = geo.get("country_code") or "-"
        if new_rep.get("ok"):
            _finish_step(True, f"Verified! Exit IP {ip_s} ({cc_s}) — Antigravity & Gemini OK")
        else:
            reason = new_rep.get("antigravity_error") or new_rep.get("google_error") or "warning"
            _finish_step(False, f"Connected ({ip_s}, {cc_s}), but check reported: {reason}", warn=True)
    except Exception:
        pass

    print(_dim(f"  Auto-failover armed with {len(ranked)} server(s) — switches automatically if active drops."))
    print()
    if pause:
        _prompt(_dim("  Press Enter to continue..."))
    return True, _green(msg_act), new_rep


def _run_autofix_vpn_wizard(
    preferred_port,
    pdir,
    *,
    source_mode="auto",
    raw_text=None,
    anti_dpi=False,
    base_text="",
    free_source="top100",
    free_limit=40,
):
    """
    Beginner-friendly 1-click wizard:
    1. Ensures Xray-core is installed
    2. Loads/scans configs (configs.txt, pasted link/sub, healthy_configs.txt, or free list)
    3. Speed-tests top 5 healthy servers
    4. Activates Built-in VPN with auto-failover on Antigravity's port
    Returns (ok, notice_msg, ip_rep_or_none).
    """
    pdir = pdir or _proxy_dir()
    print()
    print(_bold("=" * 64))
    print(_bold("  Built-in VPN — Auto-Setup & Speed Optimization"))
    print(_bold("=" * 64))

    if not agy_checker.find_xray_binary(pdir):
        ok_x, msg_x = _interactive_install_xray(pdir, auto=True)
        if not ok_x and source_mode != "paste":
            print(f"  {msg_x}")
            _prompt(_dim("  Press Enter to continue..."))
            return False, msg_x, None

    active_cfg, cfg_count, _ = _resolve_configs_file(pdir)
    healthy_path, healthy_count = _resolve_healthy_file(pdir)
    up = (os.environ.get("AGY_UPSTREAM_PROXY") or "").strip() or None
    shuffle = False
    limit = 0

    if raw_text is None:
        if source_mode == "paste":
            print()
            entered = _read_smart_input()
            if not entered.strip():
                return False, _yellow("Setup cancelled."), None
            raw_text, load_err = _load_pasted_or_url_input(
                entered, base_text, up, pdir, "Loading your configs..."
            )
            if raw_text is None:
                _prompt(_dim("  Press Enter to continue..."))
                return False, load_err, None
        elif source_mode == "healthy" and healthy_count > 0:
            with open(healthy_path, encoding="utf-8", errors="replace") as f:
                raw_text = f.read()
            links = agy_checker.extract_links(raw_text, allow_bare_ips=bool(base_text.strip()))
            return _activate_builtin_vpn_from_candidates(
                links,
                preferred_port,
                pdir,
                base_text=base_text,
                anti_dpi=anti_dpi,
                verify_antigravity=True,
            )
        elif source_mode == "configs" or (source_mode == "auto" and cfg_count > 0):
            print(_cyan(f"  Using your configs file: {active_cfg} ({cfg_count} configs)"))
            with open(active_cfg, encoding="utf-8", errors="replace") as f:
                raw_text = f.read()
        else:
            shuffle = (free_source != "top100")
            limit = free_limit
            try:
                raw_text = _run_with_spinner(
                    f"Downloading free V2Ray server list ({free_source})...",
                    lambda: agy_checker.load_input_text(
                        "", source=free_source, proxy_url=up, base_text=base_text
                    ),
                )
                _finish_step(True, f"Loaded free config list ({free_source})")
            except Exception as exc:
                _finish_step(False, f"Could not download free list: {exc}", warn=True)
                print(_yellow("  You can paste your own V2Ray link / subscription URL instead:"))
                entered = _read_smart_input()
                if not entered.strip():
                    return False, _yellow("Built-in VPN setup cancelled."), None
                raw_text, load_err = _load_pasted_or_url_input(
                    entered, base_text, up, pdir, "Loading your configs..."
                )
                if raw_text is None:
                    _prompt(_dim("  Press Enter to continue..."))
                    return False, load_err, None

    if not agy_checker.extract_links(raw_text, allow_bare_ips=bool(base_text.strip())):
        msg = _yellow("No valid V2Ray, proxy, or Clean IP links found.")
        print(f"  {msg}")
        _prompt(_dim("  Press Enter to continue..."))
        return False, msg, None

    def _do_scan(use_dpi):
        print()
        dpi_note = " (Anti-DPI Fragment ON)" if use_dpi else ""
        print(_cyan(f"  Scanning configs for Antigravity & Gemini compatibility{dpi_note}..."))

        def _on_prog(done, tot, r):
            tag = _format_status_badge(r.status)
            ms_s = f"{r.ms}ms" if r.ms > 0 else "-"
            cc_s = r.country_code or "-"
            print(f"  [{done}/{tot}] {tag} {ms_s:<6} {cc_s:<4} {r.name[:30]}" + (f" ({r.err})" if r.err else ""))

        return agy_checker.scan_configs(
            raw_text,
            base_text=base_text,
            need="antigravity",
            mode="fast",
            anti_dpi=agy_checker.AntiDpiProfile(enabled=use_dpi),
            limit=limit,
            shuffle=shuffle,
            pdir=pdir,
            progress_cb=_on_prog,
        )

    try:
        results = _do_scan(anti_dpi)
        healthy = [r for r in results if r.status in ("ok", "reachable")]
        if not healthy and not anti_dpi:
            print()
            print(_yellow("  No healthy servers succeeded in standard mode."))
            ans = _prompt("  Retry scan with Anti-DPI TLS Fragment enabled? [Y/n]: ").lower()
            if ans not in ("n", "no"):
                anti_dpi = True
                results = _do_scan(True)
                healthy = [r for r in results if r.status in ("ok", "reachable")]
    except Exception as exc:
        msg = _report_error(
            "vpn-setup",
            "Built-in VPN scan failed.",
            exc=exc,
            pdir=pdir,
        )
        print(f"  {msg}")
        _prompt(_dim("  Press Enter to continue..."))
        return False, msg, None

    if not healthy:
        msg = _yellow("No working servers for Antigravity found in this list. Try pasting another subscription or config.")
        print(f"\n  {msg}\n")
        _prompt(_dim("  Press Enter to continue..."))
        return False, msg, None

    results = _benchmark_scan_results(
        results,
        base_text=base_text,
        anti_dpi=anti_dpi,
        pdir=pdir,
    )
    _print_scan_results(results, only_ok=True)
    healthy = [r for r in results if r.status in ("ok", "reachable")]
    _save_healthy_configs(results, active_cfg, pdir)
    return _activate_builtin_vpn_from_candidates(
        healthy,
        preferred_port,
        pdir,
        base_text=base_text,
        anti_dpi=anti_dpi,
    )


def _offer_startup_autofix(preferred_port, pdir, ip_rep):
    """
    When startup IP check detects 403, blocked country, or unreachable Antigravity,
    offer a clear 1-click Built-in VPN scan & setup flow for beginners.
    Returns (notice_or_empty, updated_ip_rep).
    """
    geo = (ip_rep or {}).get("geo") or {}
    ip_s = geo.get("ip") or "unknown"
    cc_s = geo.get("country_code") or "?"
    reason = (
        (ip_rep or {}).get("antigravity_error")
        or (ip_rep or {}).get("google_error")
        or (" ; ".join((ip_rep or {}).get("warnings") or []))
        or "Connection is blocked or restricted for Antigravity"
    )
    active_cfg, cfg_count, _ = _resolve_configs_file(pdir)
    _, healthy_count = _resolve_healthy_file(pdir)
    vpn_state = agy_vpn.load_vpn_state(pdir)

    print()
    print(_yellow("=" * 64))
    print(_yellow("  ! Antigravity Needs a Working Route (Built-in VPN Available)"))
    print(_yellow("=" * 64))
    print(f"  Current IP : {ip_s} ({cc_s})")
    print(f"  Problem    : {_red(reason)}")
    print()
    print("  No external VPN app is needed! AgyConnect can:")
    print("    • Scan V2Ray configs & find servers that work with Antigravity")
    print("    • Speed-test the top 5 fastest servers")
    print("    • Connect Built-in VPN directly to Antigravity (auto-failover armed)")
    print()
    if vpn_state.get("enabled"):
        src_hint = "Re-scan fresh configs & reconnect Built-in VPN"
    elif cfg_count > 0:
        src_hint = f"Auto-Scan configs.txt ({cfg_count} configs) & Enable Built-in VPN"
    elif healthy_count > 0:
        src_hint = f"Speed-Test saved healthy_configs.txt ({healthy_count}) & Enable Built-in VPN"
    else:
        src_hint = "Scan free public list (top100, top 40) & Enable Built-in VPN"

    print(f"  [1] {src_hint}  " + _green("[Recommended]"))
    print("  [2] Paste my own V2Ray config / subscription URL")
    if cfg_count > 0 or healthy_count > 0 or vpn_state.get("enabled"):
        print("  [3] Scan free public list (top100, top 40) & Enable Built-in VPN")
    print("  [0] Skip for now (go to Control Center)")
    print()

    ch = _prompt("  Select [1]: ", normalize_digits=True).lower()
    if ch in ("", "1", "y", "yes"):
        if not vpn_state.get("enabled") and cfg_count == 0 and healthy_count > 0:
            _, msg, new_rep = _run_autofix_vpn_wizard(preferred_port, pdir, source_mode="healthy")
        else:
            _, msg, new_rep = _run_autofix_vpn_wizard(preferred_port, pdir, source_mode="auto")
        return msg, (new_rep or ip_rep)
    if ch == "2":
        _, msg, new_rep = _run_autofix_vpn_wizard(preferred_port, pdir, source_mode="paste")
        return msg, (new_rep or ip_rep)
    if ch == "3" and (cfg_count > 0 or healthy_count > 0 or vpn_state.get("enabled")):
        _, msg, new_rep = _run_autofix_vpn_wizard(preferred_port, pdir, source_mode="free")
        return msg, (new_rep or ip_rep)
    return "", ip_rep


def builtin_vpn_menu(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None, ip_rep=None):
    """Unified Built-in VPN & V2Ray Scanner menu."""
    return config_scanner_menu(preferred_port, pdir=pdir, ip_rep=ip_rep)


def _read_smart_input():
    """
    Read pasted V2Ray links, base64, Clean IPs, a file path, or an https:// subscription URL.
    Returns immediately after 1 line if the user entered a single URL or existing file path;
    otherwise reads multi-line input until a blank line.
    """
    print(_dim("  Paste V2Ray links, Base64, file path, or https:// subscription URL"))
    print(_dim("  (Press Enter on an empty line to start, or 'c' / '0' to cancel):"))
    lines = []
    while True:
        ln = _prompt("  > ")
        stripped = ln.strip()
        if not lines:
            if stripped.lower() in ("", "c", "0", "q", "back"):
                return ""
            unquoted = stripped.strip('"').strip("'")
            if (
                (stripped.startswith(("http://", "https://")) and " " not in stripped)
                or (unquoted and os.path.isfile(os.path.expanduser(unquoted)))
            ):
                return os.path.expanduser(unquoted) if os.path.isfile(os.path.expanduser(unquoted)) else stripped
        if ln == "":
            break
        lines.append(ln)
    return "\n".join(lines)


def _scanner_settings_menu(cfg, last_results, pdir):
    """Optional advanced settings & export menu (kept out of the quick-scan path)."""
    notice = ""
    while True:
        _clear_screen()
        xray_path = agy_checker.find_xray_binary(pdir)
        br_avail = agy_browser_region.has_browser()
        br_signed = agy_browser_region.has_browser_session(pdir)

        print(_bold("  Scanner Settings & Tools"))
        print("  " + "-" * 60)
        if notice:
            print(f"  {notice}\n")
            notice = ""

        dpi_txt = _green("ON") if cfg["anti_dpi"] else _dim("OFF")
        base_txt = _cyan(cfg["base"][:34] + ("..." if len(cfg["base"]) > 34 else "")) if cfg["base"] else _dim("None (Direct)")
        br_txt = _green("Signed in (Full Browser Mode)") if br_signed else (_dim("Off (Fast Mode)") if br_avail else _dim("No browser"))

        print(f"  [1] Anti-DPI Fragment Profile : {dpi_txt}")
        print(f"  [2] Base Config (Chain/CleanIP): {base_txt}")
        print(f"  [3] Free List Source & Limit  : {cfg['source']} (max {cfg['free_limit']})")
        print(f"  [4] Google Browser Check      : {br_txt}")
        print(f"  [5] Xray-core Engine          : {_green(xray_path) if xray_path else _yellow('Not installed')}")
        if last_results:
            print("  [6] Export Last Results (base64 / json / xray)")
        print("  [0] Back")
        print()

        ch = _prompt("  Select: ", normalize_digits=True).lower()
        if ch in ("0", "q", "back", ""):
            return
        if ch == "1":
            cfg["anti_dpi"] = not cfg["anti_dpi"]
            notice = _green(f"Anti-DPI set to {'ON' if cfg['anti_dpi'] else 'OFF'}.")
        elif ch == "2":
            val = _prompt("  Paste Base link / file path (or Enter to clear): ").strip()
            if val and os.path.isfile(os.path.expanduser(val)):
                with open(os.path.expanduser(val), encoding="utf-8", errors="replace") as f:
                    val = f.read().strip()
            cfg["base"] = val
            notice = _green("Updated Base config." if val else "Cleared Base config.")
        elif ch == "3":
            src = _prompt(f"  Source [top100/verified/fast/secure/all/heavy] ({cfg['source']}): ").strip().lower()
            if src in agy_checker.FREE_SOURCES:
                cfg["source"] = src
            lim = _prompt(f"  Max configs for free list ({cfg['free_limit']}): ", normalize_digits=True).strip()
            if lim.isdigit() and int(lim) > 0:
                cfg["free_limit"] = int(lim)
            notice = _green(f"Free list: {cfg['source']} (max {cfg['free_limit']}).")
        elif ch == "4":
            if br_signed:
                ans = _prompt("  Sign out & remove isolated Chrome session? [y/N]: ").lower()
                if ans in ("y", "yes"):
                    agy_browser_region.browser_logout(pdir)
                    notice = _green("Signed out of isolated Chrome profile.")
            elif not br_avail:
                notice = _red("No Chrome/Edge/Brave browser found.")
            else:
                print(_cyan("  Opening isolated Chrome window — finish Google sign-in, then close or wait..."))
                try:
                    agy_browser_region.browser_login(pdir)
                    notice = _green("Google browser session saved.")
                except Exception as exc:
                    notice = _red(f"Browser sign-in failed: {exc}")
        elif ch == "5":
            _, notice = _interactive_install_xray(pdir, auto=False)
        elif ch == "6" and last_results:
            fmt = _prompt("  Format [links/base64/json/xray] (default base64): ").strip().lower() or "base64"
            out_path = _prompt("  Output file path: ").strip()
            if out_path:
                try:
                    prof = agy_checker.AntiDpiProfile(enabled=cfg["anti_dpi"])
                    content = agy_checker.export_results(
                        last_results, fmt=fmt, base_text=cfg["base"], profile=prof, only_ok=True
                    )
                    with open(os.path.expanduser(out_path), "w", encoding="utf-8") as f:
                        f.write(content)
                    notice = _green(f"Exported to {out_path}")
                except Exception as exc:
                    notice = _red(f"Export failed: {exc}")
        else:
            notice = _yellow("Unknown option.")


def _load_pasted_or_url_input(entered, base_text, proxy_url, pdir, spinner_msg):
    """Resolve pasted text, a single subscription URL, or a local file path into config text."""
    stripped = entered.strip()
    if (stripped.startswith(("http://", "https://")) and "\n" not in stripped) or os.path.isfile(stripped):
        try:
            text = _run_with_spinner(
                spinner_msg,
                lambda: agy_checker.load_input_text(stripped, proxy_url=proxy_url, base_text=base_text),
            )
            return text, ""
        except Exception as exc:
            err_notice = _report_error(
                "load-configs",
                "Failed to load configs or download URL.",
                exc=exc,
                pdir=pdir,
            )
            return None, err_notice
    return entered, ""


def _is_browser_session_error(exc):
    """Return True if *exc* indicates an unauthenticated or expired Google browser session."""
    if isinstance(exc, agy_browser_region.BrowserRegionError):
        return True
    if isinstance(exc, agy_checker.CheckerError):
        msg = str(exc).lower()
        return any(k in msg for k in ("browser session", "not signed in", "browser-login"))
    return False


def _clear_healthy_files(active_cfg_path, pdir):
    """Remove or empty saved healthy_configs.txt caches without touching configs.txt."""
    targets = [os.path.join(pdir, "healthy_configs.txt")]
    if active_cfg_path:
        beside = os.path.join(os.path.dirname(os.path.abspath(active_cfg_path)), "healthy_configs.txt")
        if os.path.abspath(beside) != os.path.abspath(targets[0]):
            targets.append(beside)
    cwd_healthy = os.path.join(os.getcwd(), "healthy_configs.txt")
    if os.path.isfile(cwd_healthy) and all(os.path.abspath(cwd_healthy) != os.path.abspath(t) for t in targets):
        targets.append(cwd_healthy)
    for path in targets:
        if os.path.isfile(path):
            try:
                os.remove(path)
            except OSError:
                pass


def config_scanner_menu(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None, ip_rep=None):
    """Unified Built-in VPN & V2Ray / Config List Scanner menu."""
    pdir = pdir or _proxy_dir()
    if agy_vpn.maintenance_mode():
        agy_vpn.disable_for_maintenance(pdir)
    notice = ""
    last_results = []
    auto_tried_xray = False
    browser_disabled = False
    cfg = {"anti_dpi": False, "base": "", "source": "top100", "free_limit": 40}

    vpn_init = agy_vpn.load_vpn_state(pdir)
    if vpn_init.get("anti_dpi"):
        cfg["anti_dpi"] = True
    if vpn_init.get("base_text") and not cfg["base"]:
        cfg["base"] = vpn_init["base_text"]

    bg_lock = threading.Lock()
    bg_state = {"running": False, "summary": None, "thread": None, "count": 0}
    pool_gen = [0]
    bg_launched_once = False

    def _start_bg_quick_check(cur_servers, base_txt, use_dpi):
        my_gen = pool_gen[0]
        orig_links = [s.get("link") or "" for s in cur_servers]
        with bg_lock:
            bg_state["running"] = True
            bg_state["summary"] = None
            bg_state["count"] = len(cur_servers)

        def _worker():
            try:
                summary = agy_vpn.quick_verify_saved_pool(
                    pdir=pdir,
                    base_text=base_txt,
                    anti_dpi=use_dpi,
                    timeout=5.0,
                    expected_links=orig_links,
                    abort_fn=lambda: pool_gen[0] != my_gen,
                )
            except Exception:
                summary = {"checked": len(orig_links), "kept": len(orig_links), "removed": 0, "aborted": True, "removed_names": []}
            with bg_lock:
                if pool_gen[0] == my_gen:
                    bg_state["summary"] = summary
                bg_state["running"] = False

        th = threading.Thread(target=_worker, name="agy-vpn-quickcheck", daemon=True)
        with bg_lock:
            bg_state["thread"] = th
        th.start()

    try:
        while True:
            _clear_screen()
            st = collect_system_status(preferred_port, pdir)
            print_status_banner(st, ip_rep=ip_rep)
            xray_path = agy_checker.find_xray_binary(pdir)
            if not xray_path and not auto_tried_xray:
                auto_tried_xray = True
                _, msg_x = _interactive_install_xray(pdir, auto=True)
                notice = msg_x
                xray_path = agy_checker.find_xray_binary(pdir)

            active_cfg, cfg_count, _ = _resolve_configs_file(pdir)
            _, healthy_count = _resolve_healthy_file(pdir)
            br_signed = agy_browser_region.has_browser_session(pdir) and not browser_disabled
            mode_lbl = "Full (API + Browser)" if br_signed else "Fast (Antigravity + Gemini API + GeoIP)"
            dpi_lbl = "ON" if cfg["anti_dpi"] else "OFF"

            vpn_state = st.get("vpn_state") or agy_vpn.load_vpn_state(pdir)
            vpn_rt = st.get("vpn_runtime") or agy_vpn.load_vpn_runtime(pdir)
            servers = vpn_state.get("servers") or []
            active_idx = int(vpn_state.get("active_index") or 0)
            vpn_enabled = bool(vpn_state.get("enabled"))
            maint = agy_vpn.maintenance_mode()

            if not bg_launched_once and servers and not vpn_enabled and not maint:
                bg_launched_once = True
                _start_bg_quick_check(servers, cfg["base"] or vpn_state.get("base_text", ""), cfg["anti_dpi"])

            with bg_lock:
                bg_running = bg_state["running"]
                bg_count = bg_state["count"]
                bg_summary = bg_state["summary"]
                bg_state["summary"] = None

            if bg_summary and not bg_summary.get("aborted") and not notice:
                kept = int(bg_summary.get("kept") or 0)
                checked = int(bg_summary.get("checked") or 0)
                removed = int(bg_summary.get("removed") or 0)
                if removed > 0 and kept == 0:
                    notice = _red(f"Background check: all {checked} saved server(s) failed/filtered and were removed.")
                elif removed > 0:
                    notice = _yellow(f"Background check: {kept}/{checked} server(s) working ({removed} dead/filtered removed).")
                elif checked > 0:
                    notice = _green(f"Background check: all {kept} saved server(s) reachable.")

            active_srv = servers[active_idx] if (0 <= active_idx < len(servers)) else {}
            active_name = vpn_rt.get("active_name") or active_srv.get("name") or (f"#{active_idx + 1}" if servers else "")
            if maint:
                vpn_status_txt = _yellow(f"{agy_vpn.MAINTENANCE_LABEL} — Built-in VPN disabled (scanner active)")
            elif vpn_enabled:
                vpn_status_txt = _green(f"ON — {active_name or 'Active'}")
            elif servers:
                vpn_status_txt = _yellow(f"OFF ({len(servers)} saved server(s) ready)")
            else:
                vpn_status_txt = _dim("OFF (no saved servers)")

            print(_bold("  Built-in VPN & V2Ray Config Scanner"))
            if maint:
                print("  " + _yellow(f"!! {agy_vpn.MAINTENANCE_LABEL}: {agy_vpn.MAINTENANCE_MESSAGE_EN}"))
            print(f"  VPN Status    : {vpn_status_txt}")
            print(f"  Configs File  : {_cyan(active_cfg)} " + (_green(f"({cfg_count} ready)") if cfg_count > 0 else _yellow("(empty)")))
            meta_line = f"  Scanner Mode  : {_dim(mode_lbl)} | Anti-DPI: {_dim(dpi_lbl)}"
            sw_count = int(vpn_rt.get("switch_count") or 0)
            if sw_count > 0:
                last_reason = vpn_rt.get("last_switch_reason") or vpn_state.get("last_switch_reason") or ""
                meta_line += f" | Failovers: {sw_count}" + (f" ({last_reason})" if last_reason else "")
            print(meta_line)
            if bg_running:
                print(f"  Pool Check    : {_yellow(f'Testing {bg_count} saved server(s) in background (no speed-test; Enter to refresh)...')}")
            print("-" * 64)
            if servers:
                _print_vpn_pool_table(servers, active_index=active_idx, enabled=vpn_enabled)
            if notice:
                print(f"  {notice}\n")
                notice = ""

            cnt_label = f"({cfg_count} ready)" if cfg_count > 0 else "(empty)"
            print("  " + _bold("--- Scan / Add Configs ---"))
            print(f"  [1] Scan configs.txt {cnt_label}")
            print("  [i] Import config file into configs.txt & test")
            print("  [2] Paste configs / subscription URL / file path")
            print(f"  [3] Scan free public list ({cfg['source']}, top {cfg['free_limit']})")
            print()
            if servers:
                print("  " + _bold("--- Built-in VPN Controls ---"))
                if maint:
                    print("  " + _yellow(f"[4-7] Disabled — Built-in VPN is {agy_vpn.MAINTENANCE_LABEL}"))
                else:
                    if vpn_enabled:
                        print("  " + _red(f"[4] Turn OFF Built-in VPN  (active: {active_name})"))
                    else:
                        print("  " + _green(f"[4] Turn ON Built-in VPN   (connect #{active_idx + 1} {active_name})"))
                    print(f"  [5] Switch server  (choose 1-{len(servers)})")
                    if len(servers) > 1:
                        print("  [6] Next backup server")
                    print("  [7] Re-test & speed-rank Top 5")
                clear_hint = "delete saved list" if maint else ("stop VPN & delete list" if vpn_enabled else "delete old server list")
                print("  " + _yellow(f"[8] Clear saved servers  ({clear_hint})"))
                print()
            elif healthy_count > 0:
                print("  " + _bold("--- Saved Cache ---"))
                print("  " + _yellow("[8] Clear saved healthy_configs.txt cache"))
                print()
            print("  " + _bold("--- Options ---"))
            print("  [9] Settings & Export  " + _dim("(Anti-DPI, Base, Browser, Xray)"))
            print("  [0] Back")
            print()

            choice = _prompt("  Select [0-9]: ", normalize_digits=True).lower()
            if choice in ("0", "q", "back"):
                return ip_rep
            if choice == "":
                continue
            if maint and choice in ("4", "5", "6", "7", "o", "x", "w", "n", "t"):
                notice = _yellow(
                    f"Built-in VPN is {agy_vpn.MAINTENANCE_LABEL} — connect/switch controls are disabled. "
                    "Scanning and testing configs still works."
                )
                continue
            if choice in ("8", "c") and (servers or healthy_count > 0):
                pool_gen[0] += 1
                ok_c, msg_c = agy_vpn.clear_saved_vpn_pool(pdir=pdir, preferred_port=preferred_port)
                _clear_healthy_files(active_cfg, pdir)
                ip_rep = None
                notice = (_green if ok_c else _yellow)(msg_c)
                continue
            if choice in ("5", "w") and servers:
                pool_gen[0] += 1
                pick = _prompt(f"  Server # to activate (1-{len(servers)}): ", normalize_digits=True).strip()
                if pick.isdigit() and 1 <= int(pick) <= len(servers):
                    idx = int(pick) - 1
                    ok_s, msg_s, _ = _run_with_spinner(
                        f"Switching Built-in VPN to #{idx + 1} ({servers[idx].get('name')})...",
                        lambda: agy_vpn.switch_vpn_server(idx, pdir=pdir, preferred_port=preferred_port),
                    )
                    notice = (_green if ok_s else _red)(msg_s)
                    if ok_s:
                        try:
                            ip_rep = check_ip_deep(timeout=5.0, pdir=pdir)
                        except Exception:
                            pass
                else:
                    notice = _red("Invalid server number.")
                continue
            if choice in ("6", "n") and len(servers) > 1:
                pool_gen[0] += 1
                ok_n, msg_n, _ = _run_with_spinner(
                    "Switching to next backup server...",
                    lambda: agy_vpn.failover_next_server(pdir=pdir, preferred_port=preferred_port),
                )
                notice = (_green if ok_n else _red)(msg_n)
                if ok_n:
                    try:
                        ip_rep = check_ip_deep(timeout=5.0, pdir=pdir)
                    except Exception:
                        pass
                continue
            if choice in ("7", "t") and servers:
                pool_gen[0] += 1
                _, notice, new_rep = _activate_builtin_vpn_from_candidates(
                    servers,
                    preferred_port,
                    pdir,
                    base_text=cfg["base"] or vpn_state.get("base_text", ""),
                    anti_dpi=cfg["anti_dpi"],
                    verify_antigravity=True,
                    force_benchmark=True,
                )
                if new_rep is not None:
                    ip_rep = new_rep
                continue
            if ((choice == "4" and servers and vpn_enabled) or (choice == "x" and vpn_enabled)):
                pool_gen[0] += 1
                ok_off, msg_off = agy_vpn.disable_builtin_vpn(pdir=pdir, preferred_port=preferred_port)
                notice = (_green if ok_off else _yellow)(msg_off)
                ip_rep = None
                continue
            if ((choice == "4" and servers and not vpn_enabled) or (choice == "o" and servers and not vpn_enabled)):
                with bg_lock:
                    cur_th = bg_state["thread"] if bg_state["running"] else None
                if cur_th is not None and cur_th.is_alive():
                    _run_with_spinner(
                        "Finishing quick check of saved servers...",
                        lambda: cur_th.join(timeout=4.5),
                    )
                    vpn_state = agy_vpn.load_vpn_state(pdir)
                    servers = vpn_state.get("servers") or []
                    active_idx = int(vpn_state.get("active_index") or 0)
                    if not servers:
                        notice = _red("All saved servers failed quick check and were removed. Please scan fresh configs.")
                        continue
                pool_gen[0] += 1
                ok_on, msg_on, _ = _run_with_spinner(
                    "Turning ON Built-in VPN...",
                    lambda: agy_vpn.switch_vpn_server(active_idx, pdir=pdir, preferred_port=preferred_port),
                )
                notice = (_green if ok_on else _red)(msg_on)
                if ok_on:
                    try:
                        ip_rep = check_ip_deep(timeout=5.0, pdir=pdir)
                    except Exception:
                        pass
                continue
            if choice in ("9", "s"):
                prev_dpi = cfg["anti_dpi"]
                prev_base = cfg["base"]
                _scanner_settings_menu(cfg, last_results, pdir)
                if agy_browser_region.has_browser_session(pdir):
                    browser_disabled = False
                if (cfg["anti_dpi"] != prev_dpi or cfg["base"] != prev_base) and servers:
                    pool_gen[0] += 1
                    vpn_state["anti_dpi"] = cfg["anti_dpi"]
                    vpn_state["base_text"] = cfg["base"]
                    agy_vpn.save_vpn_state(vpn_state, pdir=pdir)
                    if vpn_enabled:
                        agy_vpn.sync_proxy_daemon(preferred_port=preferred_port, pdir=pdir)
                continue

            raw_text = ""
            shuffle = False
            limit = 0
            up = (os.environ.get("AGY_UPSTREAM_PROXY") or "").strip() or None

            if choice == "i":
                pool_gen[0] += 1
                src_path = _prompt("  Config file path to import into configs.txt: ").strip()
                if not src_path:
                    notice = _yellow("Import cancelled.")
                    continue
                try:
                    added, msg_imp, target_cfg = _merge_configs_into_file(src_path, active_cfg, pdir)
                except Exception as exc:
                    notice = _report_error("config-import", f"Import failed: {exc}", exc=exc, pdir=pdir)
                    continue
                if not added:
                    notice = _yellow(msg_imp)
                    continue
                print(_green(f"  {msg_imp}"))
                _, raw_text = _read_text_file_safely(target_cfg)
            elif choice == "1":
                pool_gen[0] += 1
                if cfg_count == 0:
                    print()
                    print(_yellow(f"  configs.txt is empty: {active_cfg}"))
                    entered = _read_smart_input()
                    if not entered.strip():
                        notice = _yellow(f"Add links to {active_cfg} or paste them in [2].")
                        continue
                    raw_text, load_err = _load_pasted_or_url_input(entered, cfg["base"], up, pdir, "Loading configs...")
                    if raw_text is None:
                        notice = load_err
                        continue
                else:
                    with open(active_cfg, encoding="utf-8", errors="replace") as f:
                        raw_text = f.read()
            elif choice == "2":
                pool_gen[0] += 1
                entered = _read_smart_input()
                if not entered.strip():
                    notice = _yellow("No configs entered.")
                    continue
                raw_text, load_err = _load_pasted_or_url_input(entered, cfg["base"], up, pdir, "Downloading / loading config list...")
                if raw_text is None:
                    notice = load_err
                    continue
            elif choice == "3":
                pool_gen[0] += 1
                shuffle = (cfg["source"] != "top100")
                limit = cfg["free_limit"]
                try:
                    raw_text = _run_with_spinner(
                        f"Downloading '{cfg['source']}' free config list...",
                        lambda: agy_checker.load_input_text("", source=cfg["source"], proxy_url=up, base_text=cfg["base"]),
                    )
                except Exception as exc:
                    notice = _report_error(
                        "download-free-list",
                        f"Could not download free list '{cfg['source']}'.",
                        exc=exc,
                        pdir=pdir,
                    )
                    continue
            else:
                notice = _yellow("Unknown option.")
                continue

            if not agy_checker.extract_links(raw_text, allow_bare_ips=bool(cfg["base"].strip())):
                notice = _yellow("No valid V2Ray, proxy, or Clean IP links found.")
                continue

            anti_dpi = agy_checker.AntiDpiProfile(enabled=cfg["anti_dpi"])
            mode = "browser" if br_signed else "fast"
            need = "all" if br_signed else "antigravity"

            print()
            print(_cyan("  Testing configs one by one..."))

            def _on_prog(done, tot, r):
                tag = _format_status_badge(r.status)
                ms_s = f"{r.ms}ms" if r.ms > 0 else "-"
                cc_s = r.country_code or "-"
                print(f"  [{done}/{tot}] {tag} {ms_s:<6} {cc_s:<4} {r.name[:30]}" + (f" ({r.err})" if r.err else ""))

            def _run_scan(scan_mode, scan_need):
                return agy_checker.scan_configs(
                    raw_text,
                    base_text=cfg["base"],
                    need=scan_need,
                    mode=scan_mode,
                    anti_dpi=anti_dpi,
                    limit=limit,
                    shuffle=shuffle,
                    pdir=pdir,
                    progress_cb=_on_prog,
                )

            try:
                try:
                    results = _run_scan(mode, need)
                except Exception as exc:
                    if mode == "browser" and _is_browser_session_error(exc):
                        browser_disabled = True
                        print(_yellow("  ! Saved Google browser session expired — falling back to Fast Mode (API + GeoIP)."))
                        print(_dim("    (Re-sign in anytime via [s] Settings & Export -> [4] Google Browser Check)"))
                        results = _run_scan("fast", "antigravity")
                    else:
                        raise
                results = _benchmark_scan_results(
                    results,
                    base_text=cfg["base"],
                    anti_dpi=cfg["anti_dpi"],
                    pdir=pdir,
                )
                last_results = results
                _print_scan_results(results, only_ok=False)
                saved_paths = _save_healthy_configs(results, active_cfg, pdir)
                healthy = [r for r in results if r.status in ("ok", "reachable")]
                if saved_paths:
                    ok_count = len(healthy)
                    print(_green(f"  Saved {ok_count} healthy config(s) to: {saved_paths[0]} (sorted best first)"))
                    print()
                if healthy and not maint:
                    if choice == "3":
                        ans_v = _prompt("  Connect Built-in VPN with fastest server (#1)? [Y/n]: ").lower()
                        connect_now = ans_v not in ("n", "no")
                    else:
                        print(_cyan("  [v] Activate Built-in VPN with fastest server (#1) on Antigravity (Recommended)"))
                        print(_dim("  [Enter] Return to menu"))
                        post = _prompt("  Select [Enter]: ").lower()
                        connect_now = post in ("v", "y", "yes")
                    if connect_now:
                        _, notice, new_rep = _activate_builtin_vpn_from_candidates(
                            healthy,
                            preferred_port,
                            pdir,
                            base_text=cfg["base"],
                            anti_dpi=cfg["anti_dpi"],
                        )
                        if new_rep is not None:
                            ip_rep = new_rep
                elif healthy:
                    print(_yellow(
                        f"  Built-in VPN is {agy_vpn.MAINTENANCE_LABEL} — scan/test completed; "
                        f"{len(healthy)} healthy config(s) saved for later. Connection is disabled."
                    ))
                    _prompt(_dim("  Press Enter to continue..."))
                else:
                    _prompt(_dim("  Press Enter to continue..."))
            except Exception as exc:
                notice = _report_error(
                    "scan",
                    "Config scan failed.",
                    exc=exc,
                    pdir=pdir,
                )
    finally:
        pool_gen[0] += 1


TELEGRAM_GROUP_URL = "https://t.me/+oaiLS5lL1bk3OTk0"


def _github_repo_url():
    repo = agy_version.detect_github_repo() or agy_version.DEFAULT_GITHUB_REPO
    return f"https://github.com/{repo}"


def _open_community_link(url, label):
    """Open a community/repo URL in the default browser and return a status notice."""
    opened = False
    try:
        opened = bool(webbrowser.open(url))
    except Exception:
        opened = False
    if opened:
        return _green(f"Opened {label} in your browser: {url}")
    return _cyan(f"{label}: {url}")


def _resolve_update_proxy(pdir=None):
    """Return upstream proxy from env or active Built-in VPN for GitHub update checks."""
    up = (os.environ.get("AGY_UPSTREAM_PROXY") or "").strip()
    if up:
        return up
    try:
        vpn_up = agy_vpn.get_active_proxy_url(pdir)
        if vpn_up:
            return vpn_up
    except Exception:
        pass
    return None


def _reexec_current_process(extra_env=None):
    """Replace the current process with a fresh launch of the updated script."""
    script = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else os.path.abspath(__file__)
    args = [sys.executable, script] + list(sys.argv[1:])
    env = dict(os.environ)
    env.pop("AGY_NO_REEXEC", None)
    if extra_env:
        env.update(extra_env)
    if sys.platform == "win32":
        rc = subprocess.call(args, env=env)
        sys.exit(rc)
    os.execve(sys.executable, args, env)


def _interactive_auto_update(pdir):
    """Check GitHub for updates and automatically download/apply them if confirmed."""
    up = _resolve_update_proxy(pdir)
    info = _run_with_spinner(
        "Checking GitHub for the latest AgyConnect release...",
        lambda: agy_version.check_for_updates(pdir=pdir, proxy_url=up, timeout=5.0, force=True),
    )
    if info.get("status") == "error":
        print("  " + _red(f"Update check failed: {info.get('error') or 'network error'}"))
        ans = _prompt("  Try downloading latest from main branch anyway? [y/N]: ").lower()
        if ans not in ("y", "yes"):
            return _yellow("Update cancelled.")
        tag = ""
    elif info.get("update_available"):
        latest = info.get("latest") or "?"
        print("  " + _green(f"New version available: v{latest} (current: v{agy_version.VERSION})"))
        ans = _prompt("  Download and install update now? [Y/n]: ").lower()
        if ans in ("n", "no"):
            return _yellow("Update cancelled.")
        tag = latest
    else:
        print("  " + _green(f"AgyConnect is already up to date (v{agy_version.VERSION})."))
        ans = _prompt("  Re-download / force sync latest files from GitHub? [y/N]: ").lower()
        if ans not in ("y", "yes"):
            return _dim(f"Already on latest version (v{agy_version.VERSION}).")
        tag = info.get("latest") or ""

    res = _run_with_spinner(
        "Downloading and applying AgyConnect update...",
        lambda: agy_version.apply_update(pdir=pdir, proxy_url=up, tag=tag),
    )
    if not res.get("ok"):
        return _red(res.get("message") or "Update failed.")

    print("  " + _green(res.get("message") or "Update complete!"))
    print("  " + _cyan("Restarting AgyConnect with the updated version..."))
    vpn_was_enabled = False
    try:
        st_v = agy_vpn.load_vpn_state(pdir)
        vpn_was_enabled = bool(st_v.get("enabled"))
        if vpn_was_enabled:
            agy_vpn.disable_builtin_vpn(pdir=pdir)
    except Exception:
        pass
    try:
        disable_proxy_service(agy_launcher.DEFAULT_PORT, pdir=pdir)
    except Exception:
        pass
    time.sleep(0.5)
    _reexec_current_process(
        extra_env={"AGY_RESTORE_VPN_ON_RESTART": "1"} if vpn_was_enabled else None
    )
    return _green(res.get("message") or "Update complete!")


def _venv_python_for_tui(pdir):
    """Return path to isolated .venv Python if it has Textual installed, else None."""
    if not pdir:
        return None
    if sys.platform == "win32":
        cand = os.path.join(pdir, ".venv", "Scripts", "python.exe")
    else:
        cand = os.path.join(pdir, ".venv", "bin", "python")
    if not os.path.isfile(cand):
        return None
    try:
        if os.path.abspath(cand) == os.path.abspath(sys.executable):
            return None
    except Exception:
        pass
    return cand


def _should_use_tui(classic=False):
    if classic or (os.environ.get("AGY_CLASSIC_UI") or "").strip().lower() in ("1", "true", "yes"):
        return False
    if _prompt is not _ORIG_PROMPT:
        return False
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except Exception:
        return False


def _launch_tui_if_available(preferred_port, pdir):
    """Launch the modern Textual TUI using bundled vendor packages (or .venv fallback)."""
    for vdir in (os.path.join(_HERE, "vendor"), os.path.join(pdir or "", "vendor")):
        if vdir and os.path.isdir(vdir) and vdir not in sys.path:
            sys.path.insert(0, vdir)
    try:
        import agy_tui  # noqa: F401
        import textual  # noqa: F401
    except ImportError:
        if os.environ.get("AGY_NO_REEXEC") != "1":
            vpy = _venv_python_for_tui(pdir)
            if vpy:
                try:
                    chk = subprocess.run(
                        [vpy, "-c", "import textual"],
                        capture_output=True,
                        timeout=4,
                    )
                    if chk.returncode == 0:
                        env = dict(os.environ)
                        env["AGY_NO_REEXEC"] = "1"
                        if sys.platform == "win32":
                            rc = subprocess.call([vpy, os.path.abspath(__file__)] + sys.argv[1:], env=env)
                            sys.exit(rc)
                        os.execve(vpy, [vpy, os.path.abspath(__file__)] + sys.argv[1:], env)
                except Exception:
                    pass
        return None
    import agy_tui
    return agy_tui.run_tui(preferred_port=preferred_port, pdir=pdir)


def run_interactive_panel(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None, classic=False):
    pdir = pdir or _proxy_dir()
    if _should_use_tui(classic=classic):
        tui_rc = _launch_tui_if_available(preferred_port, pdir)
        if tui_rc is not None:
            return tui_rc
    if (os.environ.pop("AGY_RESTORE_VPN_ON_RESTART", "") or "").strip() == "1":
        try:
            enable_proxy_service(preferred_port, pdir=pdir, launch_app=False)
            vst = agy_vpn.load_vpn_state(pdir)
            if vst.get("servers") and not agy_vpn.maintenance_mode():
                agy_vpn.switch_vpn_server(
                    int(vst.get("active_index") or 0), pdir=pdir, preferred_port=preferred_port
                )
        except Exception:
            pass
    update_box = [None]
    cleaned_up = [False]

    def _disconnect_vpn_on_exit():
        if cleaned_up[0]:
            return
        cleaned_up[0] = True
        try:
            st_v = agy_vpn.load_vpn_state(pdir)
            if st_v.get("enabled"):
                agy_vpn.disable_builtin_vpn(pdir=pdir, preferred_port=preferred_port)
        except Exception:
            pass

    prev_sig_handlers = {}
    if threading.current_thread() is threading.main_thread():
        def _on_term_sig(_signum, _frame):
            _disconnect_vpn_on_exit()
            raise SystemExit(0)

        for sig_name in ("SIGHUP", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    prev_sig_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, _on_term_sig)
                except (ValueError, OSError):
                    pass

    atexit.register(_disconnect_vpn_on_exit)
    try:
        def _bg_update_check():
            try:
                up = _resolve_update_proxy(pdir)
                update_box[0] = agy_version.check_for_updates(pdir=pdir, proxy_url=up, timeout=2.0)
            except Exception:
                update_box[0] = None

        threading.Thread(target=_bg_update_check, daemon=True).start()
        ok, startup_msg, ip_rep = startup_with_checklist(preferred_port, pdir=pdir, check_ip=True)
        if "\n  WARN:" in (startup_msg or ""):
            head_msg, warn_msg = startup_msg.split("\n  WARN:", 1)
            notice = (_green if ok else _red)(head_msg) + "\n  " + _yellow("! " + warn_msg.strip())
        else:
            notice = (_green if ok else _red)(startup_msg)

        if ip_rep is not None and not ip_rep.get("ok") and not (os.environ.get("AGY_UPSTREAM_PROXY") or "").strip():
            if agy_vpn.maintenance_mode():
                geo_s = (ip_rep.get("geo") or {})
                reason_s = ip_rep.get("antigravity_error") or ip_rep.get("google_error") or "restricted"
                notice = _yellow(
                    f"Current VPN/Route NOT GOOD ({geo_s.get('ip', '?')} {geo_s.get('country_code', '?')} — {reason_s}). "
                    f"Built-in VPN is {agy_vpn.MAINTENANCE_LABEL}; switch your VPN and press [3] to re-check."
                )
            else:
                fix_notice, ip_rep = _offer_startup_autofix(preferred_port, pdir, ip_rep)
                if fix_notice:
                    notice = fix_notice

        while True:
            _clear_screen()
            st = collect_system_status(preferred_port, pdir)
            print_status_banner(st, ip_rep=ip_rep, update_info=update_box[0])
            if notice:
                print(f"  {notice}\n")
                notice = ""

            is_on = st["proxy_running"] or st["service_enabled"]
            vpn_state = st.get("vpn_state") or {}
            vpn_rt = st.get("vpn_runtime") or {}
            maint = agy_vpn.maintenance_mode()
            if maint:
                vpn_menu_hint = _yellow(f"{agy_vpn.MAINTENANCE_LABEL} — VPN disabled, scanner only")
            elif vpn_state.get("enabled") and vpn_rt.get("status") == "connected":
                vpn_menu_hint = _green(f"ON: {vpn_rt.get('active_name') or 'Active'}")
            elif vpn_state.get("enabled"):
                vpn_menu_hint = _yellow("Connecting / Failover")
            else:
                vpn_menu_hint = _dim("configs.txt / Paste / Free List / Speed-Test")

            print("  [1] Account Switcher")
            if is_on:
                print("  [2] Disable Proxy")
            else:
                print("  [2] Enable Proxy & Attach")
            if st["app_running"]:
                print("  [l] Relaunch & Attach Antigravity")
            else:
                print("  [l] Launch Antigravity")
            print("  [3] Check Current IP & Antigravity")
            print(f"  [4] Built-in VPN & V2Ray Scanner ({vpn_menu_hint})")
            print("  " + "-" * 60)
            print("  [5] Check & Auto-Update AgyConnect")
            print("  [6] Join Telegram Group")
            print("  [7] Star on GitHub")
            print("  [0] Exit")
            print()

            choice = _prompt("  Select option: ", normalize_digits=True).lower()
            if choice in ("0", "q", "exit"):
                return 0
            if choice == "":
                continue
            if choice in ("4", "v"):
                ip_rep = config_scanner_menu(preferred_port, pdir=pdir, ip_rep=ip_rep)
            elif choice == "1":
                account_switcher_menu(preferred_port, pdir=pdir)
            elif choice == "l":
                ok_l, msg_l = _run_with_spinner(
                    "Launching Antigravity with proxy...",
                    lambda: launch_antigravity_with_proxy(preferred_port, pdir=pdir),
                )
                notice = (_green if ok_l else _red)(msg_l)
            elif choice == "2":
                if is_on:
                    ok_d, msg_d = disable_proxy_service(preferred_port, pdir=pdir)
                    notice = (_green if ok_d else _yellow)(msg_d)
                    if st["app_running"]:
                        ans = _prompt("  Antigravity is running. Restart without proxy? [y/N]: ").lower()
                        if ans in ("y", "yes"):
                            agy_launcher._quit_antigravity(timeout=8.0)
                            warn = agy_accounts._relaunch_antigravity(pdir, attach_proxy=False)
                            if warn:
                                notice = _yellow(warn)
                else:
                    ok_e, msg_e = auto_startup_connect(preferred_port, pdir=pdir)
                    notice = (_green if ok_e else _red)(msg_e)
            elif choice == "3":
                try:
                    ip_rep = _run_with_spinner(
                        "Checking outbound IP, Gemini API, and Antigravity endpoints...",
                        lambda: check_ip_deep(pdir=pdir),
                    )
                    if sys.stdout.isatty():
                        sys.stdout.write("\r\033[K")
                    _print_ip_report(ip_rep)
                except Exception as exc:
                    print("  " + _report_error(
                        "check-ip",
                        "Outbound IP / Antigravity check failed.",
                        exc=exc,
                        pdir=pdir,
                    ))
                _prompt(_dim("  Press Enter to continue..."))
            elif choice == "5":
                notice = _interactive_auto_update(pdir)
                update_box[0] = None
            elif choice == "6":
                notice = _open_community_link(TELEGRAM_GROUP_URL, "Telegram Group")
            elif choice == "7":
                notice = _open_community_link(_github_repo_url(), "GitHub Repo (please give a Star!)")
            else:
                notice = _yellow("Unknown option.")
    finally:
        _disconnect_vpn_on_exit()
        try:
            atexit.unregister(_disconnect_vpn_on_exit)
        except Exception:
            pass
        for sig, prev_h in prev_sig_handlers.items():
            try:
                signal.signal(sig, prev_h)
            except (ValueError, OSError):
                pass


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description="AgyConnect Terminal Control Center & Account Switcher")
    ap.add_argument("--port", type=int, default=int(os.environ.get("AGY_PROXY_PORT", agy_launcher.DEFAULT_PORT)))
    ap.add_argument("--classic", action="store_true", help="Use classic line-based text menu instead of Textual TUI")
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("status", help="Print current proxy, app, and account status")
    upd = sub.add_parser("update", help="Check GitHub for a newer AgyConnect version")
    upd.add_argument("--repo", default="", help="GitHub repo (owner/repo) to check")
    upd.add_argument("--proxy", default=None, help="Optional proxy URL for GitHub API")
    cip = sub.add_parser("check-ip", help="Check outbound IP, country, Gemini API, and Antigravity endpoints")
    cip.add_argument("--proxy", default=None, help="Check through a specific socks5:// or http:// proxy")
    cip.add_argument("--browser", action="store_true", help="Also run signed-in Chromium region check (requires --proxy)")

    sc = sub.add_parser("scan", help="Batch-check V2Ray/proxy/Clean-IP configs for Gemini & Antigravity")
    sc.add_argument("input", nargs="?", default="", help="File path, subscription URL, '-' for stdin, or raw link text")
    sc.add_argument("--source", choices=agy_checker.FREE_SOURCES, default="", help="Preset free V2Ray config list")
    sc.add_argument("--base", default="", help="Base config (link, file, or Xray JSON) for chained mode or Clean IPs")
    sc.add_argument("--need", choices=("all", "antigravity", "both", "studio", "gemini", "reach"), default="antigravity")
    sc.add_argument("--browser", action="store_true", help="Run signed-in Chromium region check for AI Studio & Gemini")
    sc.add_argument("--anti-dpi", action="store_true", help="Enable PattN-style TLS fragmenting + cipher/ALPN/fp profile")
    sc.add_argument("--clean-ip", default="", help="Override entry hop IP (keeps original domain as SNI/Host)")
    sc.add_argument("--limit", type=int, default=0, help="Maximum configs to test (0 = all)")
    sc.add_argument("--concurrency", type=int, default=12, help="Parallel connectivity/API workers")
    sc.add_argument("--browser-concurrency", type=int, default=3, help="Parallel browser region checks")
    sc.add_argument("--timeout", type=float, default=10.0, help="Per-probe timeout in seconds")
    sc.add_argument("--shuffle", action="store_true", help="Shuffle input list before limiting")
    sc.add_argument("--no-geo", action="store_true", help="Skip exit IP Geo/ISP lookup")
    sc.add_argument("--only-ok", action="store_true", help="Only display healthy configs in summary table")
    sc.add_argument("--out", default="", help="Export results to file")
    sc.add_argument("--format", dest="export_fmt", choices=("links", "base64", "json", "xray"), default="links")
    sc.add_argument("--flavor", choices=("std", "patt"), default="std", help="Xray JSON export flavor")
    sc.add_argument("--connect", action="store_true", help="Speed-test top healthy servers and activate Built-in VPN")
    sc.add_argument("--top", type=int, default=agy_vpn.DEFAULT_TOP_SPEED_COUNT, help="Number of top servers to speed-test with --connect")

    vpn_p = sub.add_parser("vpn", help="Manage Built-in V2Ray VPN (speed-test top 5 & auto-failover)")
    vpn_sub = vpn_p.add_subparsers(dest="vpn_cmd", required=True)
    vpn_sub.add_parser("status", help="Show Built-in VPN pool and active server status")
    vpn_setup = vpn_sub.add_parser("setup", help="Scan configs, speed-test top N, and activate Built-in VPN")
    vpn_setup.add_argument("input", nargs="?", default="", help="Config file path, URL, or omit for configs.txt / free list")
    vpn_setup.add_argument("--source", choices=agy_checker.FREE_SOURCES, default="")
    vpn_setup.add_argument("--limit", type=int, default=40)
    vpn_setup.add_argument("--top", type=int, default=agy_vpn.DEFAULT_TOP_SPEED_COUNT)
    vpn_setup.add_argument("--anti-dpi", action="store_true")
    vpn_setup.add_argument("--base", default="")
    vpn_sub.add_parser("next", help="Switch Built-in VPN to the next backup server")
    vpn_sw = vpn_sub.add_parser("switch", help="Switch Built-in VPN to server # (1-based)")
    vpn_sw.add_argument("index", type=int)
    vpn_sub.add_parser("off", help="Turn off Built-in VPN (keeps local Antigravity proxy)")

    sub.add_parser("browser-login", help="Sign into isolated Chrome profile for Gemini/AI Studio region checks")
    sub.add_parser("browser-logout", help="Delete isolated Chrome profile")
    ix = sub.add_parser("install-xray", help="Download official XTLS/Xray-core binary into ~/.config/agy-proxy/bin")
    ix.add_argument("--proxy", default=None, help="Optional proxy URL for downloading Xray-core")

    en = sub.add_parser("enable", help="Enable proxy and auto-start service")
    en.add_argument("--launch", action="store_true", help="Also launch/re-attach Antigravity")
    sub.add_parser("disable", help="Disable proxy and auto-start service")

    acc_p = sub.add_parser("account", help="Manage saved Antigravity accounts")
    acc_sub = acc_p.add_subparsers(dest="acc_cmd", required=True)
    acc_sub.add_parser("list", help="List saved accounts")
    acc_save = acc_sub.add_parser("save", help="Save currently signed-in account")
    acc_save.add_argument("name", nargs="?", default=None)
    acc_sw = acc_sub.add_parser("switch", help="Switch to a saved account")
    acc_sw.add_argument("name")
    acc_sw.add_argument("--no-restart", action="store_true")
    acc_del = acc_sub.add_parser("delete", help="Delete a saved account")
    acc_del.add_argument("name")
    acc_sub.add_parser("doctor", help="Check local account store consistency")

    args = ap.parse_args(argv)
    pdir = _proxy_dir()

    try:
        return _dispatch_cli(args, pdir)
    except Exception as exc:
        print(
            _report_error(
                f"cli:{args.cmd or 'panel'}",
                "Unexpected error occurred.",
                exc=exc,
                pdir=pdir,
            ),
            file=sys.stderr,
        )
        return 1


def _dispatch_cli(args, pdir):

    if args.cmd is None:
        return run_interactive_panel(args.port, pdir=pdir, classic=getattr(args, "classic", False))

    if args.cmd == "status":
        up_info = agy_version.check_for_updates(pdir=pdir, timeout=2.0)
        print_status_banner(collect_system_status(args.port, pdir), update_info=up_info)
        return 0

    if args.cmd == "update":
        up_proxy = args.proxy or (os.environ.get("AGY_UPSTREAM_PROXY") or "").strip() or None
        info = agy_version.check_for_updates(
            pdir=pdir,
            repo=args.repo or None,
            proxy_url=up_proxy,
            timeout=5.0,
            force=True,
        )
        print(f"AgyConnect version: v{info['current']}")
        if info["status"] == "unconfigured":
            print(_yellow("GitHub repository is not configured yet (set AGY_GITHUB_REPO=owner/repo or clone from GitHub)."))
            return 0
        if info["status"] == "error":
            print(_red(f"Update check failed: {info['error']}"))
            return 1
        if info["update_available"]:
            print(_green(f"New version available: v{info['latest']}"))
            print(f"Update command: {info['update_cmd']}")
            if info.get("release_url"):
                print(f"Release page  : {info['release_url']}")
        else:
            print(_green(f"You are on the latest version (v{info['current']})."))
        return 0

    if args.cmd == "check-ip":
        try:
            rep = check_ip_deep(proxy_url=args.proxy, check_browser=args.browser, pdir=pdir)
        except Exception as exc:
            print(_report_error("check-ip", "Outbound IP check failed.", exc=exc, pdir=pdir), file=sys.stderr)
            return 1
        _print_ip_report(rep)
        return 0 if rep["ok"] else 1

    if args.cmd == "scan":
        try:
            base_text = args.base
            if base_text and os.path.isfile(base_text):
                with open(base_text, encoding="utf-8", errors="replace") as f:
                    base_text = f.read()
            up = (os.environ.get("AGY_UPSTREAM_PROXY") or "").strip() or None
            raw_text = agy_checker.load_input_text(
                args.input, source=args.source, proxy_url=up, base_text=base_text
            )
            profile = agy_checker.AntiDpiProfile(
                enabled=bool(args.anti_dpi or args.clean_ip),
                clean_ip=args.clean_ip,
            )
            mode = "browser" if args.browser else "fast"
            need = "all" if (args.browser and args.need == "antigravity") else args.need

            def _cli_prog(done, tot, r):
                tag = _format_status_badge(r.status)
                ms_s = f"{r.ms}ms" if r.ms > 0 else "-"
                cc_s = r.country_code or "-"
                print(
                    f"  [{done}/{tot}] {tag} {ms_s:<6} {cc_s:<4} {r.name[:30]}"
                    + (f" ({r.err})" if r.err else ""),
                    flush=True,
                )

            results = agy_checker.scan_configs(
                raw_text,
                base_text=base_text,
                need=need,
                mode=mode,
                anti_dpi=profile,
                limit=args.limit,
                concurrency=args.concurrency,
                browser_concurrency=args.browser_concurrency,
                timeout=args.timeout,
                shuffle=args.shuffle,
                check_geo=not args.no_geo,
                pdir=pdir,
                progress_cb=_cli_prog,
            )
            results = _benchmark_scan_results(
                results,
                base_text=base_text,
                anti_dpi=profile.enabled,
                top_n=args.top,
                pdir=pdir,
            )
            _print_scan_results(results, only_ok=args.only_ok)
            if args.out:
                exported = agy_checker.export_results(
                    results,
                    fmt=args.export_fmt,
                    base_text=base_text,
                    profile=profile,
                    flavor=args.flavor,
                    only_ok=True,
                )
                with open(os.path.expanduser(args.out), "w", encoding="utf-8") as f:
                    f.write(exported)
                print(f"Exported to {args.out}")
            if getattr(args, "connect", False):
                healthy = [r for r in results if r.status in ("ok", "reachable")]
                if not healthy:
                    return 1
                ok_v, msg_v, _ = _activate_builtin_vpn_from_candidates(
                    healthy,
                    args.port,
                    pdir,
                    base_text=base_text,
                    anti_dpi=profile.enabled,
                    top_n=args.top,
                    pause=False,
                )
                print(msg_v)
                return 0 if ok_v else 1
            return 0 if any(r.status in ("ok", "reachable") for r in results) else 1
        except Exception as exc:
            print(_report_error("scan", "Config scan failed.", exc=exc, pdir=pdir), file=sys.stderr)
            return 1

    if args.cmd == "browser-login":
        try:
            print("Opening isolated Chromium window for Google sign-in...")
            agy_browser_region.browser_login(pdir=pdir)
            print("Google browser session saved.")
            return 0
        except Exception as exc:
            print(_report_error("browser-login", "Google browser sign-in failed.", exc=exc, pdir=pdir), file=sys.stderr)
            return 1

    if args.cmd == "browser-logout":
        agy_browser_region.browser_logout(pdir=pdir)
        print("Cleared isolated Google browser session.")
        return 0

    if args.cmd == "install-xray":
        try:
            path = agy_checker.install_xray(pdir=pdir, proxy_url=args.proxy)
            print(f"Installed xray at {path}")
            return 0
        except Exception as exc:
            print(_report_error("install-xray", "Failed to download Xray-core.", exc=exc, pdir=pdir), file=sys.stderr)
            return 1

    if args.cmd == "enable":
        ok, msg, _ = enable_proxy_service(args.port, pdir=pdir, launch_app=args.launch)
        print(msg)
        return 0 if ok else 1

    if args.cmd == "disable":
        ok, msg = disable_proxy_service(args.port, pdir=pdir)
        print(msg)
        return 0 if ok else 1

    if args.cmd == "vpn":
        if args.vpn_cmd == "status":
            st = collect_system_status(args.port, pdir)
            v_st = st.get("vpn_state") or {}
            v_rt = st.get("vpn_runtime") or {}
            print(f"Built-in VPN: {'ON' if v_st.get('enabled') else 'OFF'} ({v_rt.get('status') or 'off'})")
            _print_vpn_pool_table(
                v_st.get("servers") or [],
                active_index=int(v_st.get("active_index") or 0),
                enabled=bool(v_st.get("enabled")),
            )
            return 0
        if args.vpn_cmd == "off":
            ok_off, msg_off = agy_vpn.disable_builtin_vpn(pdir=pdir, preferred_port=args.port)
            print(msg_off)
            return 0 if ok_off else 1
        if args.vpn_cmd == "next":
            ok_n, msg_n, _ = agy_vpn.failover_next_server(pdir=pdir, preferred_port=args.port)
            print(msg_n)
            return 0 if ok_n else 1
        if args.vpn_cmd == "switch":
            ok_s, msg_s, _ = agy_vpn.switch_vpn_server(args.index - 1, pdir=pdir, preferred_port=args.port)
            print(msg_s)
            return 0 if ok_s else 1
        if args.vpn_cmd == "setup":
            base_text = args.base
            if base_text and os.path.isfile(base_text):
                with open(base_text, encoding="utf-8", errors="replace") as f:
                    base_text = f.read()
            active_cfg, cfg_count, _ = _resolve_configs_file(pdir)
            lim = args.limit
            shuf = False
            if args.input:
                raw_text = agy_checker.load_input_text(args.input, base_text=base_text)
            elif args.source:
                raw_text = agy_checker.load_input_text("", source=args.source, base_text=base_text)
                shuf = (args.source != "top100")
            elif cfg_count > 0:
                with open(active_cfg, encoding="utf-8", errors="replace") as f:
                    raw_text = f.read()
                lim = 0
            else:
                raw_text = agy_checker.load_input_text("", source="top100", base_text=base_text)
            results = agy_checker.scan_configs(
                raw_text,
                base_text=base_text,
                need="antigravity",
                mode="fast",
                anti_dpi=agy_checker.AntiDpiProfile(enabled=args.anti_dpi),
                limit=lim,
                shuffle=shuf,
                pdir=pdir,
            )
            results = _benchmark_scan_results(
                results,
                base_text=base_text,
                anti_dpi=args.anti_dpi,
                top_n=args.top,
                pdir=pdir,
            )
            _print_scan_results(results, only_ok=True)
            healthy = [r for r in results if r.status in ("ok", "reachable")]
            if healthy:
                _save_healthy_configs(results, active_cfg, pdir)
            ok_v, msg_v, _ = _activate_builtin_vpn_from_candidates(
                healthy,
                args.port,
                pdir,
                base_text=base_text,
                anti_dpi=args.anti_dpi,
                top_n=args.top,
                pause=False,
            )
            print(msg_v)
            return 0 if ok_v else 1

    if args.cmd == "account":
        try:
            if args.acc_cmd == "list":
                _auto_save_active_if_needed(pdir)
                st, items = agy_accounts.list_accounts(pdir=pdir)
                _print_accounts_table(st, items)
                return 0
            if args.acc_cmd == "save":
                prof = agy_accounts.save_current_account(args.name, pdir=pdir)
                print(f"Saved '{prof['name']}' ({prof.get('email') or 'token'}).")
                return 0
            if args.acc_cmd == "switch":
                st = collect_system_status(args.port, pdir)
                res = agy_accounts.switch_account(
                    args.name,
                    restart=not args.no_restart,
                    attach_proxy=st["proxy_running"] or st["service_enabled"],
                    pdir=pdir,
                )
                print(f"Switched to '{res['profile']['name']}'.")
                if res.get("launch_warning"):
                    print(f"Warning: {res['launch_warning']}", file=sys.stderr)
                return 0
            if args.acc_cmd == "delete":
                agy_accounts.delete_account(args.name, pdir=pdir)
                print(f"Deleted '{args.name}'.")
                return 0
            if args.acc_cmd == "doctor":
                rep = agy_accounts.doctor_accounts(pdir=pdir)
                print(f"Consistent: {rep['ok']}, Saved: {rep['saved_count']}")
                for k, v in rep["stores"].items():
                    print(f"  {k}: {v['email']} ({v['fp']})")
                return 0 if rep["ok"] else 1
        except agy_accounts.AccountSwitcherError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
