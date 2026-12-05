#!/usr/bin/env python3
"""
Built-in V2Ray VPN, Top-N Speed Benchmark & Auto-Failover Manager for AgyConnect.

Manages a persistent local tunnel (Xray-core or direct proxy) behind `agy_proxy.py`
so Antigravity routes through the fastest healthy V2Ray server on `127.0.0.1:8899`
with zero external VPN client required and automatic failover when a server drops,
stalls, or gets blocked (HTTP 403).
"""
import concurrent.futures
import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import agy_checker  # noqa: E402

DEFAULT_TOP_SPEED_COUNT = 5
DEFAULT_MAX_POOL = 15
WATCHDOG_INTERVAL_SEC = 25.0
FAILURE_COOLDOWN_SEC = 45.0
DEGRADED_RETRY_SEC = 30.0

MAINTENANCE_ENV = "AGY_VPN_MAINTENANCE"
MAINTENANCE_LABEL = "Under Maintenance"
MAINTENANCE_MESSAGE_EN = (
    "Built-in VPN is temporarily disabled (Under Maintenance). "
    "Config scanning and testing remain active."
)

_BOOT_EPOCH_CACHE = None
_POOL_MUTEX = threading.RLock()


def maintenance_mode():
    """Return True while the Built-in VPN is disabled for repairs.

    Maintenance is OFF by default. Set ``AGY_VPN_MAINTENANCE=1`` to disable
    the Built-in VPN for maintenance.
    """
    raw = (os.environ.get(MAINTENANCE_ENV) or "0").strip().lower()
    return raw not in ("0", "false", "off", "no", "disabled")


def maintenance_notice():
    """Short maintenance notice for logs and UI."""
    return f"{MAINTENANCE_LABEL} — {MAINTENANCE_MESSAGE_EN}"


def disable_for_maintenance(pdir=None):
    """Force Built-in VPN off while keeping configs/scanner data intact."""
    pdir = _proxy_dir(pdir)
    state = load_vpn_state(pdir)
    was_enabled = bool(state.get("enabled"))
    state["enabled"] = False
    state["last_switch_reason"] = "maintenance"
    save_vpn_state(state, pdir=pdir)
    save_vpn_runtime(default_vpn_runtime(), pdir=pdir)
    if was_enabled:
        agy_checker.log_kit_event(
            "INFO",
            "vpn:maintenance",
            "Built-in VPN was disabled because it is under maintenance.",
            pdir=pdir,
        )
    return was_enabled


def _maintenance_result(pdir):
    return False, MAINTENANCE_MESSAGE_EN, load_vpn_runtime(pdir)


def get_boot_epoch():
    """Return approximate OS boot Unix timestamp (seconds), or None if unavailable."""
    global _BOOT_EPOCH_CACHE
    if _BOOT_EPOCH_CACHE is not None:
        return _BOOT_EPOCH_CACHE
    val = None
    try:
        if sys.platform == "darwin":
            r = subprocess.run(
                ["sysctl", "-n", "kern.boottime"],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if r.returncode == 0 and r.stdout:
                import re
                m = re.search(r"\bsec\s*=\s*(\d+)", r.stdout)
                if m:
                    val = int(m.group(1))
        elif sys.platform.startswith("linux"):
            with open("/proc/stat", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("btime "):
                        tok = line.split()[1]
                        if tok.isdigit():
                            val = int(tok)
                        break
        elif sys.platform == "win32":
            import ctypes
            tick_ms = ctypes.windll.kernel32.GetTickCount64()
            val = int(time.time() - (tick_ms / 1000.0))
    except Exception:
        val = None
    if val is not None:
        _BOOT_EPOCH_CACHE = val
    return val


def is_state_from_previous_boot(state):
    """Return True if `state` has Built-in VPN enabled from before the current OS boot."""
    if not isinstance(state, dict) or not state.get("enabled"):
        return False
    cur_boot = get_boot_epoch()
    if cur_boot is None:
        return False
    saved_boot = state.get("boot_time")
    if saved_boot is not None:
        try:
            return cur_boot > float(saved_boot) + 15.0
        except (TypeError, ValueError):
            pass
    updated_at = state.get("updated_at")
    if updated_at:
        try:
            return float(updated_at) < float(cur_boot) - 15.0
        except (TypeError, ValueError):
            pass
    return False


def disable_if_previous_boot(pdir=None):
    """If Built-in VPN was left enabled from a previous OS boot, turn it off safely."""
    pdir = _proxy_dir(pdir)
    state = load_vpn_state(pdir)
    if not is_state_from_previous_boot(state):
        return False
    state["enabled"] = False
    state["last_switch_reason"] = "auto-disconnected after reboot"
    save_vpn_state(state, pdir=pdir)
    save_vpn_runtime(default_vpn_runtime(), pdir=pdir)
    agy_checker.log_kit_event(
        "INFO",
        "vpn:reboot-reset",
        "Built-in VPN was disabled automatically after system restart.",
        pdir=pdir,
    )
    return True


def _proxy_dir(pdir=None):
    return agy_checker._proxy_dir(pdir)


def _state_path(pdir=None):
    return os.path.join(_proxy_dir(pdir), "vpn_state.json")


def _runtime_path(pdir=None):
    return os.path.join(_proxy_dir(pdir), "vpn_runtime.json")


def _xray_log_path(pdir=None):
    return os.path.join(_proxy_dir(pdir), "xray.log")


def _atomic_write_json(path, payload):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def _read_json(path, default):
    if not os.path.isfile(path):
        return copy.deepcopy(default)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return copy.deepcopy(default)


def default_vpn_state():
    return {
        "enabled": False,
        "active_index": 0,
        "anti_dpi": False,
        "base_text": "",
        "servers": [],
        "last_switch_reason": "",
        "config_source": "",
        "boot_time": None,
        "updated_at": 0.0,
    }


def default_vpn_runtime():
    return {
        "enabled": False,
        "status": "off",
        "proxy_url": "",
        "listen_port": 0,
        "active_index": -1,
        "active_name": "",
        "active_cc": "",
        "active_ip": "",
        "active_speed_kbps": 0.0,
        "active_ping_ms": 0,
        "pool_size": 0,
        "switch_count": 0,
        "last_switch_reason": "",
        "last_error": "",
        "xray_pid": None,
        "updated_at": 0.0,
    }


def load_vpn_state(pdir=None):
    raw = _read_json(_state_path(pdir), default_vpn_state())
    base = default_vpn_state()
    base.update(raw)
    if not isinstance(base.get("servers"), list):
        base["servers"] = []
    base["enabled"] = bool(base.get("enabled"))
    base["anti_dpi"] = bool(base.get("anti_dpi"))
    base["base_text"] = str(base.get("base_text") or "")
    base["config_source"] = str(base.get("config_source") or "")
    idx = int(base.get("active_index") or 0)
    if base["servers"]:
        if not (0 <= idx < len(base["servers"])):
            idx = 0
    else:
        idx = 0
    base["active_index"] = idx
    return base


def save_vpn_state(state, pdir=None):
    clean = default_vpn_state()
    clean.update(state or {})
    if clean.get("enabled") and not clean.get("boot_time"):
        clean["boot_time"] = get_boot_epoch()
    elif not clean.get("enabled"):
        clean["boot_time"] = None
    clean["updated_at"] = time.time()
    _atomic_write_json(_state_path(pdir), clean)
    return clean


def load_vpn_runtime(pdir=None):
    raw = _read_json(_runtime_path(pdir), default_vpn_runtime())
    base = default_vpn_runtime()
    base.update(raw)
    return base


def save_vpn_runtime(runtime, pdir=None):
    clean = default_vpn_runtime()
    clean.update(runtime or {})
    clean["updated_at"] = time.time()
    _atomic_write_json(_runtime_path(pdir), clean)
    return clean


def _is_tcp_reachable(url, timeout=0.6):
    if not url:
        return False
    try:
        u = urllib.parse.urlsplit(url if "://" in url else f"http://{url}")
        host = u.hostname
        if not host:
            return False
        scheme = u.scheme.lower()
        port = u.port or (443 if scheme == "https" else (1080 if scheme.startswith("socks") else 80))
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def get_active_proxy_url(pdir=None):
    """Return active Built-in VPN upstream proxy URL if enabled and reachable, else None."""
    if maintenance_mode():
        return None
    state = load_vpn_state(pdir)
    if not state.get("enabled"):
        return None
    rt = load_vpn_runtime(pdir)
    if not rt.get("enabled"):
        return None
    url = (rt.get("proxy_url") or "").strip()
    if not url or rt.get("status") not in ("connected", "switching"):
        return None
    if _is_tcp_reachable(url, timeout=0.4):
        return url
    return None


def format_speed(speed_kbps):
    """Format kbps into human-readable Mbps or kbps string."""
    val = float(speed_kbps or 0.0)
    if val <= 0:
        return "-"
    if val >= 1000.0:
        return f"{val / 1000.0:.1f} Mbps"
    return f"{int(round(val))} kbps"


def result_to_server_entry(res):
    """Convert an agy_checker.ConfigResult into a persistent VPN pool entry dict."""
    return {
        "link": res.link,
        "name": res.name or res.ip or res.protocol or "server",
        "protocol": res.protocol or "",
        "country_code": res.country_code or "",
        "ip": res.ip or "",
        "isp": res.isp or "",
        "is_datacenter": bool(res.is_datacenter),
        "is_ipv6": bool(res.is_ipv6),
        "ping_ms": int(res.ms or 0),
        "speed_kbps": float(getattr(res, "speed_kbps", 0.0) or 0.0),
        "ttfb_ms": 0,
        "status": "ok" if res.status in ("ok", "reachable") else str(res.status or "error"),
        "fail_count": 0,
        "last_error": str(res.err or ""),
    }


def _link_to_server_entry(link, base_text=""):
    tok = (link or "").strip()
    has_base = bool((base_text or "").strip())
    clean_ip = agy_checker.parse_clean_ip_token(tok) if has_base else None
    if clean_ip is not None:
        ip_s, port_i = clean_ip
        label = f"{ip_s}:{port_i}" if port_i else ip_s
        return {
            "link": tok,
            "name": label,
            "protocol": "clean-ip",
            "country_code": "",
            "ip": ip_s,
            "isp": "",
            "is_datacenter": False,
            "is_ipv6": ":" in ip_s,
            "ping_ms": 0,
            "speed_kbps": 0.0,
            "ttfb_ms": 0,
            "status": "ok",
            "fail_count": 0,
            "last_error": "",
        }
    try:
        name, out = agy_checker.parse_link(tok)
        proto = out.get("protocol", "unknown")
    except Exception:
        name, proto = tok[:28], "unknown"
    return {
        "link": tok,
        "name": name or tok[:28],
        "protocol": proto,
        "country_code": "",
        "ip": "",
        "isp": "",
        "is_datacenter": False,
        "is_ipv6": False,
        "ping_ms": 0,
        "speed_kbps": 0.0,
        "ttfb_ms": 0,
        "status": "ok",
        "fail_count": 0,
        "last_error": "",
    }


def _free_loopback_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def detect_tun_interface_ip():
    """Return local outbound IP if it matches a known virtual TUN subnet, else ''."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.2)
            s.connect(("1.1.1.1", 53))
            local_ip = s.getsockname()[0]
    except OSError:
        return ""
    if local_ip.startswith(("172.19.0.", "198.18.", "198.19.")):
        return local_ip
    return ""


def cleanup_orphan_vpn_configs(pdir=None):
    """Remove leftover `agy_vpn_*.json` temp files in `pdir` when no managed xray is alive."""
    pdir = _proxy_dir(pdir)
    if not os.path.isdir(pdir):
        return 0
    pid_file = os.path.join(pdir, "vpn_xray.pid")
    if os.path.isfile(pid_file):
        try:
            with open(pid_file, encoding="utf-8") as pf:
                raw = pf.read().strip()
            if raw.isdigit():
                import agy_launcher
                if agy_launcher._pid_alive(int(raw)):
                    return 0
        except Exception:
            pass
    removed = 0
    try:
        for name in os.listdir(pdir):
            if (name.startswith("agy_vpn_") and name.endswith(".json")) or (
                name.startswith("agy_xray_err_") and name.endswith(".log")
            ):
                try:
                    os.remove(os.path.join(pdir, name))
                    removed += 1
                except OSError:
                    pass
    except OSError:
        pass
    return removed


class ManagedTunnel:
    """Persistent local tunnel for one V2Ray/Clean-IP or direct proxy server."""

    def __init__(self, link, base_text="", anti_dpi=False, pdir=None, startup_timeout=4.5, track_pid=True):
        self.link = (link or "").strip()
        self.base_text = base_text or ""
        self.anti_dpi = bool(anti_dpi)
        self.pdir = _proxy_dir(pdir)
        self.startup_timeout = startup_timeout
        self.track_pid = bool(track_pid)
        self.proxy_url = ""
        self.port = 0
        self.proc = None
        self.xray_pid = None
        self._cfg_path = None
        self._err_path = None
        self._stop_frag = lambda: None
        self.protocol = ""
        self.label = ""

    def start(self):
        prof = agy_checker.AntiDpiProfile(enabled=self.anti_dpi)
        label, proto, direct_proxy, outs, stop_frag = agy_checker.build_tunnel_outbounds(
            self.link, base_text=self.base_text, anti_dpi=prof
        )
        self.label = label
        self.protocol = proto
        self._stop_frag = stop_frag or (lambda: None)

        try:
            if direct_proxy:
                norm = direct_proxy if "://" in direct_proxy else f"http://{direct_proxy}"
                u = urllib.parse.urlsplit(norm)
                scheme = (u.scheme or "").lower()
                if scheme not in ("http", "https", "socks5", "socks5h") or not u.hostname:
                    raise agy_checker.CheckerError(f"Unsupported direct proxy scheme for Built-in VPN: {scheme}")
                port = u.port or (443 if scheme == "https" else (1080 if scheme.startswith("socks") else 80))
                try:
                    with socket.create_connection((u.hostname, port), timeout=min(self.startup_timeout, 3.0)):
                        pass
                except OSError as exc:
                    raise agy_checker.CheckerError(f"Direct proxy {u.hostname}:{port} unreachable: {exc}")
                self.proxy_url = norm
                self.port = port
                return self

            xray_bin = agy_checker.find_xray_binary(self.pdir)
            if not xray_bin:
                raise agy_checker.CheckerError(
                    "Xray-core binary not found. Run `agy-panel install-xray` or open Scanner to auto-download."
                )

            os.makedirs(self.pdir, exist_ok=True)
            last_err = None
            for attempt in range(3):
                self.port = _free_loopback_port()
                cfg = agy_checker.build_managed_xray_config(
                    outs, self.port, log_file=_xray_log_path(self.pdir)
                )
                fd, self._cfg_path = tempfile.mkstemp(prefix="agy_vpn_", suffix=".json", dir=self.pdir)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        json.dump(cfg, f, indent=2)
                except Exception:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    raise

                err_fd, self._err_path = tempfile.mkstemp(
                    prefix="agy_xray_err_", suffix=".log", dir=self.pdir
                )
                err_fh = os.fdopen(err_fd, "wb")
                try:
                    self.proc = subprocess.Popen(
                        [xray_bin, "run", "-c", self._cfg_path],
                        env=agy_checker.clean_proxy_env(),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=err_fh,
                        **agy_checker._subprocess_flags(),
                    )
                finally:
                    err_fh.close()
                self.xray_pid = self.proc.pid
                if self.track_pid:
                    try:
                        pid_file = os.path.join(self.pdir, "vpn_xray.pid")
                        with open(pid_file, "w", encoding="utf-8") as pf:
                            pf.write(f"{self.xray_pid}\n")
                    except OSError:
                        pass
                deadline = time.monotonic() + self.startup_timeout
                bind_conflict = False
                while time.monotonic() < deadline:
                    if self.proc.poll() is not None:
                        rc = self.proc.returncode
                        err_txt = ""
                        if self._err_path and os.path.isfile(self._err_path):
                            try:
                                with open(self._err_path, encoding="utf-8", errors="replace") as ef:
                                    err_txt = ef.read(4096).strip()
                            except OSError:
                                pass
                        low_err = err_txt.lower()
                        if attempt < 2 and (
                            "address already in use" in low_err
                            or "only one usage of each socket address" in low_err
                            or "bind" in low_err
                        ):
                            last_err = err_txt or f"xray exited with code {rc}"
                            bind_conflict = True
                            break
                        raise agy_checker.CheckerError(err_txt or f"xray exited with code {rc}")
                    try:
                        with socket.create_connection(("127.0.0.1", self.port), timeout=0.25):
                            self.proxy_url = f"http://127.0.0.1:{self.port}"
                            return self
                    except OSError:
                        time.sleep(0.05)
                if bind_conflict:
                    self.stop()
                    continue
                raise agy_checker.CheckerError(last_err or "xray did not open local port in time")
            raise agy_checker.CheckerError(last_err or "xray failed to bind local port")
        except Exception:
            self.stop()
            raise

    def is_alive(self):
        if self.proc is None:
            return bool(self.proxy_url)
        return self.proc.poll() is None

    def stop(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=1.5)
                except Exception:
                    self.proc.kill()
                    try:
                        self.proc.wait(timeout=1.0)
                    except Exception:
                        pass
            if self.proc.stderr is not None:
                try:
                    self.proc.stderr.close()
                except Exception:
                    pass
            self.proc = None
        if self.xray_pid is not None and self.track_pid:
            pid_file = os.path.join(self.pdir, "vpn_xray.pid")
            try:
                if os.path.isfile(pid_file):
                    with open(pid_file, encoding="utf-8") as pf:
                        if pf.read().strip() == str(self.xray_pid):
                            os.remove(pid_file)
            except OSError:
                pass
        self.xray_pid = None
        for attr in ("_cfg_path", "_err_path"):
            p = getattr(self, attr, None)
            if p and os.path.isfile(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
            setattr(self, attr, None)
        try:
            self._stop_frag()
        except Exception:
            pass
        self._stop_frag = lambda: None
        self.proxy_url = ""


def _probe_tunnel_entry(proxy_url, entry, timeout=8.0, verify_antigravity=False, check_geo=False):
    """Run speed benchmark (and optional Antigravity/GeoIP verification) over `proxy_url`."""
    if verify_antigravity or not entry.get("ping_ms"):
        r_status, ms, r_err = agy_checker.probe_reach(proxy_url, timeout=min(timeout, 6.0))
        if ms > 0:
            entry["ping_ms"] = ms
        if r_status != "ok":
            entry["status"] = r_status
            entry["last_error"] = r_err
            entry["speed_kbps"] = 0.0
            return entry

    if verify_antigravity:
        ag_st, ag_err = agy_checker.probe_antigravity(proxy_url, timeout=min(timeout, 6.0))
        if ag_st != "ok":
            entry["status"] = ag_st
            entry["last_error"] = ag_err
            entry["speed_kbps"] = 0.0
            return entry

    if check_geo or not entry.get("country_code"):
        try:
            ginfo = agy_checker.probe_geo(proxy_url, timeout=min(timeout, 5.0))
            geo = ginfo.get("geo") or {}
            if geo.get("ip"):
                entry["ip"] = geo["ip"]
            if geo.get("country_code"):
                entry["country_code"] = geo["country_code"]
            if geo.get("isp"):
                entry["isp"] = geo["isp"]
            entry["is_datacenter"] = bool(ginfo.get("is_datacenter"))
            entry["is_ipv6"] = bool(ginfo.get("is_ipv6"))
        except Exception:
            pass

    sp = agy_checker.measure_download_speed(proxy_url, timeout=timeout)
    if sp["ok"]:
        entry["speed_kbps"] = sp["speed_kbps"]
        entry["ttfb_ms"] = sp["ttfb_ms"]
        if not entry.get("ping_ms"):
            entry["ping_ms"] = sp["ttfb_ms"]
        entry["status"] = "ok"
        entry["last_error"] = ""
    else:
        entry["speed_kbps"] = 0.0
        entry["last_error"] = sp.get("error") or "speed test failed"
        if entry.get("ping_ms", 0) > 0:
            # Reachable via Antigravity API even if speed CDN was unreachable
            entry["status"] = "ok"
        else:
            entry["status"] = "error"
    return entry


def benchmark_top_servers(
    candidates,
    *,
    top_n=DEFAULT_TOP_SPEED_COUNT,
    max_pool=DEFAULT_MAX_POOL,
    base_text="",
    anti_dpi=False,
    timeout=8.0,
    verify_antigravity=False,
    pdir=None,
    progress_cb=None,
):
    """
    Speed-test the top `top_n` candidate servers sequentially (uncontended bandwidth)
    and return a ranked pool of server dicts `[fastest_1, ..., backup_k]`.

    `candidates` may be a list of `agy_checker.ConfigResult`, server dicts, or link strings.
    """
    pdir = _proxy_dir(pdir)
    pool = []
    seen_links = set()

    for item in candidates or []:
        if isinstance(item, agy_checker.ConfigResult):
            if item.status not in ("ok", "reachable"):
                continue
            entry = result_to_server_entry(item)
        elif isinstance(item, dict):
            if not item.get("link"):
                continue
            entry = copy.deepcopy(item)
        elif isinstance(item, str):
            tok = item.strip()
            if not tok:
                continue
            entry = _link_to_server_entry(tok, base_text=base_text)
        else:
            continue
        link = entry["link"]
        if link in seen_links:
            continue
        seen_links.add(link)
        pool.append(entry)

    if not pool:
        return []

    capped = pool[:max(1, int(max_pool))]
    head_count = min(len(capped), max(1, int(top_n)))
    head = capped[:head_count]
    tail = capped[head_count:]

    tested_head = []
    for idx, entry in enumerate(head, 1):
        tun = ManagedTunnel(
            entry["link"], base_text=base_text, anti_dpi=anti_dpi, pdir=pdir, track_pid=False
        )
        try:
            tun.start()
            _probe_tunnel_entry(
                tun.proxy_url,
                entry,
                timeout=timeout,
                verify_antigravity=verify_antigravity,
                check_geo=not bool(entry.get("country_code")),
            )
        except Exception as exc:
            entry["speed_kbps"] = 0.0
            entry["status"] = "error"
            entry["last_error"] = agy_checker._shorten(str(exc))
        finally:
            tun.stop()
        tested_head.append(entry)
        if progress_cb is not None:
            progress_cb(idx, head_count, entry)

    def _rank_key(e):
        st = e.get("status")
        st_rank = 0 if st == "ok" else (1 if st == "reachable" else 2)
        spd = float(e.get("speed_kbps") or 0.0)
        has_spd = 0 if spd > 0 else 1
        ping = int(e.get("ping_ms") or e.get("ttfb_ms") or 999999)
        return (st_rank, has_spd, -spd, ping)

    tested_head.sort(key=_rank_key)
    healthy_head = [e for e in tested_head if e.get("status") in ("ok", "reachable")]
    failed_head = [e for e in tested_head if e.get("status") not in ("ok", "reachable")]
    # Keep working servers first (fastest -> slowest), then untested backups, then failed ones only if nothing else left
    ranked = healthy_head + tail
    if not ranked:
        ranked = failed_head
    return ranked[:max(1, int(max_pool))]


def apply_speed_test_to_results(
    results,
    *,
    top_n=DEFAULT_TOP_SPEED_COUNT,
    base_text="",
    anti_dpi=False,
    timeout=8.0,
    pdir=None,
    progress_cb=None,
):
    """
    Speed-test the top `top_n` lowest-ping healthy ConfigResult items in `results`,
    attach `speed_kbps` onto them, and sort those top `top_n` fastest-first while
    keeping remaining healthy items sorted by ping and failed/blocked items at the end.
    """
    healthy = [r for r in (results or []) if r.status in ("ok", "reachable")]
    rest = [r for r in (results or []) if r.status not in ("ok", "reachable")]
    if not healthy:
        return list(results or [])

    pdir = _proxy_dir(pdir)
    head_count = min(len(healthy), max(1, int(top_n)))
    head = healthy[:head_count]
    tail = healthy[head_count:]

    for idx, r in enumerate(head, 1):
        entry = result_to_server_entry(r)
        tun = ManagedTunnel(r.link, base_text=base_text, anti_dpi=anti_dpi, pdir=pdir, track_pid=False)
        try:
            tun.start()
            _probe_tunnel_entry(
                tun.proxy_url,
                entry,
                timeout=timeout,
                verify_antigravity=False,
                check_geo=not bool(r.country_code),
            )
            r.speed_kbps = float(entry.get("speed_kbps") or 0.0)
            if r.ms <= 0 and entry.get("ping_ms"):
                r.ms = int(entry["ping_ms"])
            if not r.country_code and entry.get("country_code"):
                r.country_code = entry["country_code"]
            if not r.ip and entry.get("ip"):
                r.ip = entry["ip"]
            if not r.isp and entry.get("isp"):
                r.isp = entry["isp"]
        except Exception as exc:
            r.speed_kbps = 0.0
            entry["speed_kbps"] = 0.0
            entry["last_error"] = agy_checker._shorten(str(exc))
        finally:
            tun.stop()
        if progress_cb is not None:
            progress_cb(idx, head_count, r, entry.get("last_error") or "")

    head.sort(key=lambda r: (
        0 if float(getattr(r, "speed_kbps", 0.0) or 0.0) > 0 else 1,
        -float(getattr(r, "speed_kbps", 0.0) or 0.0),
        r.ms if r.ms > 0 else 999999,
        r.index,
    ))
    return head + tail + rest


def quick_verify_saved_pool(
    pdir=None,
    *,
    base_text="",
    anti_dpi=False,
    timeout=5.0,
    max_workers=6,
    max_items=None,
    verify_antigravity=True,
    expected_links=None,
    abort_fn=None,
):
    """
    Quickly test saved Built-in VPN servers in parallel (ping + optional Antigravity reachability,
    NO speed test / GeoIP), remove dead or blocked servers from `vpn_state.json`,
    and return a summary dict.
    """
    pdir = _proxy_dir(pdir)
    state = load_vpn_state(pdir)
    servers = state.get("servers") or []
    if not servers:
        return {"checked": 0, "kept": 0, "removed": 0, "best_ms": 0, "total_saved": 0, "aborted": False, "removed_names": []}

    orig_links = [s.get("link") or "" for s in servers]
    if expected_links is not None and list(expected_links) != orig_links:
        return {"checked": 0, "kept": len(servers), "removed": 0, "best_ms": 0, "total_saved": len(servers), "aborted": True, "removed_names": []}

    test_count = len(servers) if max_items is None else max(1, min(len(servers), int(max_items)))
    head_servers = servers[:test_count]
    tail_servers = copy.deepcopy(servers[test_count:])

    eff_base = base_text if base_text else (state.get("base_text") or "")
    eff_dpi = bool(anti_dpi or state.get("anti_dpi"))

    def _check_one(item):
        idx, srv = item
        if abort_fn and abort_fn():
            return idx, None, False, "aborted"
        entry = copy.deepcopy(srv)
        link = entry.get("link") or ""
        if not link:
            return idx, entry, False, "empty link"
        tun = ManagedTunnel(
            link,
            base_text=eff_base,
            anti_dpi=eff_dpi,
            pdir=pdir,
            startup_timeout=min(float(timeout), 4.5),
            track_pid=False,
        )
        try:
            tun.start()
            st, ms, err = agy_checker.probe_reach(tun.proxy_url, timeout=float(timeout))
            if st != "ok":
                return idx, entry, False, err or st
            if verify_antigravity:
                ag_st, ag_err = agy_checker.probe_antigravity(tun.proxy_url, timeout=float(timeout))
                if ag_st != "ok":
                    return idx, entry, False, ag_err or ag_st
            if ms > 0:
                entry["ping_ms"] = ms
            entry["status"] = "ok"
            entry["fail_count"] = 0
            entry["last_error"] = ""
            return idx, entry, True, ""
        except Exception as exc:
            return idx, entry, False, agy_checker._shorten(str(exc))
        finally:
            tun.stop()

    workers = max(1, min(int(max_workers), len(head_servers)))
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(_check_one, enumerate(head_servers)):
            results.append(res)

    if abort_fn and abort_fn():
        return {"checked": 0, "kept": len(servers), "removed": 0, "best_ms": 0, "total_saved": len(servers), "aborted": True, "removed_names": []}

    results.sort(key=lambda t: t[0])
    kept_head = [entry for _, entry, ok, _ in results if ok]
    kept = kept_head + tail_servers
    removed_names = [
        (entry.get("name") or entry.get("ip") or f"#{idx + 1}")
        for idx, entry, ok, _ in results
        if not ok and entry is not None
    ]
    pings = [int(s.get("ping_ms") or 0) for s in kept_head if int(s.get("ping_ms") or 0) > 0]
    best_ms = min(pings) if pings else 0

    with _POOL_MUTEX:
        cur_state = load_vpn_state(pdir)
        cur_servers = cur_state.get("servers") or []
        cur_links = [s.get("link") or "" for s in cur_servers]
        if cur_links != orig_links or (abort_fn and abort_fn()):
            return {"checked": 0, "kept": len(cur_servers), "removed": 0, "best_ms": 0, "total_saved": len(cur_servers), "aborted": True, "removed_names": []}

        old_idx = int(cur_state.get("active_index") or 0)
        old_link = orig_links[old_idx] if 0 <= old_idx < len(orig_links) else ""
        new_idx = 0
        if old_link:
            for i, s in enumerate(kept):
                if (s.get("link") or "") == old_link:
                    new_idx = i
                    break

        cur_state["servers"] = kept
        cur_state["active_index"] = new_idx
        was_enabled = bool(cur_state.get("enabled"))
        if not kept and was_enabled:
            cur_state["enabled"] = False
            cur_state["last_switch_reason"] = "all saved servers failed quick check"
        elif removed_names:
            cur_state["last_switch_reason"] = "quick background check pruned dead servers"

        save_vpn_state(cur_state, pdir=pdir)
        if not kept and was_enabled:
            save_vpn_runtime(default_vpn_runtime(), pdir=pdir)

    return {
        "checked": len(head_servers),
        "kept": len(kept_head),
        "removed": len(removed_names),
        "best_ms": best_ms,
        "total_saved": len(kept),
        "aborted": False,
        "removed_names": removed_names,
    }


def clear_saved_vpn_pool(pdir=None, preferred_port=8899):
    """Turn off Built-in VPN (if active) and clear all saved servers from the pool."""
    pdir = _proxy_dir(pdir)
    with _POOL_MUTEX:
        state = load_vpn_state(pdir)
        count = len(state.get("servers") or [])
        was_enabled = bool(state.get("enabled"))
        state["enabled"] = False
        state["active_index"] = 0
        state["servers"] = []
        state["last_switch_reason"] = "cleared by user"
        save_vpn_state(state, pdir=pdir)

        if was_enabled:
            import agy_launcher

            is_default = (
                int(preferred_port) == agy_launcher.DEFAULT_PORT
                and os.path.abspath(pdir) == os.path.abspath(os.path.expanduser("~/.config/agy-proxy"))
            )
            port = agy_launcher.find_healthy_port(preferred_port, pdir, check_fallbacks=is_default)
            if port is not None:
                send_proxy_control(port, "/_agy_vpn_reload", timeout=4.0, pdir=pdir)
        save_vpn_runtime(default_vpn_runtime(), pdir=pdir)
    return True, (
        f"Cleared {count} saved server(s) from Built-in VPN pool."
        if count > 0
        else "Saved Built-in VPN server pool is already empty."
    )


class VpnSupervisor:
    """
    Background Built-in VPN manager & automatic failover watchdog hosted by `agy_proxy.py`.
    """

    def __init__(
        self,
        pdir=None,
        listen_port=8899,
        set_upstream_cb=None,
        log_cb=None,
        watchdog_interval=WATCHDOG_INTERVAL_SEC,
        probe_fn=None,
    ):
        self.pdir = _proxy_dir(pdir)
        self.listen_port = int(listen_port)
        self._set_upstream_cb = set_upstream_cb or (lambda _url: None)
        self._log_cb = log_cb or (lambda _msg: None)
        self.watchdog_interval = float(watchdog_interval)
        self._probe_fn = probe_fn or self._default_probe

        self._lock = threading.RLock()
        self._stop_ev = threading.Event()
        self._wake_ev = threading.Event()
        self._thread = None

        self._tunnel = None
        self._state = default_vpn_state()
        self._runtime = default_vpn_runtime()
        self._state_mtime = None
        self._consec_failures = 0
        self._blocked_hits = 0
        self._probe_requested = False
        self._last_probe_at = 0.0
        self._degraded_retry_at = 0.0
        self._cooldown_until = {}  # index -> monotonic timestamp
        self._gen = 0

    def _log(self, msg):
        try:
            self._log_cb(f"[vpn] {msg}")
        except Exception:
            pass

    @staticmethod
    def _default_probe(proxy_url, check_antigravity=False):
        st, ms, err = agy_checker.probe_reach(proxy_url, timeout=5.0)
        if st != "ok":
            return st, ms, err
        if check_antigravity:
            ag_st, ag_err = agy_checker.probe_antigravity(proxy_url, timeout=6.0)
            if ag_st != "ok":
                return ag_st, ms, ag_err
        return "ok", ms, ""

    def _read_state_mtime(self):
        p = _state_path(self.pdir)
        try:
            return os.stat(p).st_mtime_ns if os.path.isfile(p) else None
        except OSError:
            return None

    @staticmethod
    def _state_signature(state):
        if not isinstance(state, dict):
            return None
        return (
            bool(state.get("enabled")),
            int(state.get("active_index") or 0),
            bool(state.get("anti_dpi")),
            str(state.get("base_text") or ""),
            tuple((s.get("link") or "") for s in (state.get("servers") or [])),
        )

    def _write_runtime(self):
        save_vpn_runtime(self._runtime, self.pdir)

    def _clear_active_tunnel(self, status="off", error=""):
        if self._tunnel is not None:
            self._tunnel.stop()
            self._tunnel = None
        try:
            self._set_upstream_cb(None)
        except Exception:
            pass
        self._runtime.update({
            "enabled": bool(self._state.get("enabled")),
            "status": status,
            "proxy_url": "",
            "listen_port": 0,
            "xray_pid": None,
            "last_error": error,
        })
        self._write_runtime()

    def _activate_index(self, idx, reason="", verify_probe=False):
        if maintenance_mode():
            return False, MAINTENANCE_MESSAGE_EN
        with self._lock:
            servers = self._state.get("servers") or []
            if not (0 <= idx < len(servers)):
                return False, "invalid server index"
            srv_snapshot = copy.deepcopy(servers[idx])
            base_text = self._state.get("base_text") or ""
            anti_dpi = bool(self._state.get("anti_dpi"))
            my_gen = self._gen

        link = srv_snapshot.get("link") or ""
        tun = ManagedTunnel(link, base_text=base_text, anti_dpi=anti_dpi, pdir=self.pdir)
        ms = 0
        try:
            tun.start()
            if verify_probe:
                st, ms, err = self._probe_fn(tun.proxy_url, check_antigravity=True)
                if st != "ok":
                    raise agy_checker.CheckerError(err or f"probe status: {st}")
        except Exception as exc:
            tun.stop()
            err_short = agy_checker._shorten(str(exc))
            with self._lock:
                servers = self._state.get("servers") or []
                if 0 <= idx < len(servers):
                    servers[idx]["fail_count"] = int(servers[idx].get("fail_count") or 0) + 1
                    servers[idx]["last_error"] = err_short
                self._cooldown_until[idx] = time.monotonic() + FAILURE_COOLDOWN_SEC
            return False, err_short

        with self._lock:
            if self._stop_ev.is_set() or self._gen != my_gen or not self._state.get("enabled"):
                tun.stop()
                return False, "superseded by newer state"

            servers = self._state.get("servers") or []
            if not (0 <= idx < len(servers)):
                tun.stop()
                return False, "server list changed"
            srv = servers[idx]
            if ms > 0:
                srv["ping_ms"] = ms

            old = self._tunnel
            self._tunnel = tun
            try:
                self._set_upstream_cb(tun.proxy_url)
            except Exception as exc:
                self._tunnel = old
                tun.stop()
                return False, str(exc)

            prev_idx = int(self._state.get("active_index") or 0)
            self._state["active_index"] = idx
            if reason:
                self._state["last_switch_reason"] = reason
                self._runtime["switch_count"] = int(self._runtime.get("switch_count") or 0) + 1
                self._runtime["last_switch_reason"] = reason
            srv["fail_count"] = 0
            srv["last_error"] = ""
            srv["status"] = "ok"
            if idx != prev_idx or reason:
                save_vpn_state(self._state, self.pdir)
                self._state_mtime = self._read_state_mtime()

            self._consec_failures = 0
            self._blocked_hits = 0
            self._degraded_retry_at = 0.0
            self._last_probe_at = time.monotonic()
            self._runtime.update({
                "enabled": True,
                "status": "connected",
                "proxy_url": tun.proxy_url,
                "listen_port": tun.port,
                "active_index": idx,
                "active_name": srv.get("name") or f"Server #{idx + 1}",
                "active_cc": srv.get("country_code") or "",
                "active_ip": srv.get("ip") or "",
                "active_speed_kbps": float(srv.get("speed_kbps") or 0.0),
                "active_ping_ms": int(srv.get("ping_ms") or 0),
                "pool_size": len(servers),
                "last_error": "",
                "xray_pid": tun.xray_pid,
            })
            self._write_runtime()

        if old is not None:
            old.stop()
        self._log(
            f"connected #{idx + 1}/{len(servers)}: {self._runtime['active_name']} "
            f"({self._runtime['active_cc'] or '?'}) via {tun.proxy_url}"
            + (f" [{reason}]" if reason else "")
        )
        return True, ""

    def _activate_with_fallback(self, start_idx=0, reason="", verify_probe=False, deadline=None):
        with self._lock:
            servers = self._state.get("servers") or []
            if not servers:
                self._clear_active_tunnel(status="error", error="no servers configured")
                return False
            n_servers = len(servers)
            my_gen = self._gen
            order = [((start_idx + off) % n_servers) for off in range(n_servers)]
            now = time.monotonic()
            fresh = [i for i in order if self._cooldown_until.get(i, 0) <= now]
            stale = [i for i in order if i not in fresh]

        last_err = ""
        for idx in fresh + stale:
            if self._stop_ev.is_set() or self._gen != my_gen:
                return False
            if deadline is not None and time.monotonic() >= deadline:
                break
            ok, err = self._activate_index(idx, reason=reason, verify_probe=verify_probe)
            if ok:
                return True
            last_err = err
            self._log(f"server #{idx + 1} failed ({err}); trying next backup...")

        with self._lock:
            if self._stop_ev.is_set() or self._gen != my_gen:
                return False
            err_msg = last_err or "all servers unavailable"
            tun_ip = detect_tun_interface_ip()
            if tun_ip:
                err_msg = (
                    f"{err_msg} (external TUN VPN {tun_ip} active — disable external TUN "
                    f"or keep Built-in VPN OFF to avoid double-tunneling)"
                )
            self._degraded_retry_at = time.monotonic() + DEGRADED_RETRY_SEC
            self._clear_active_tunnel(status="degraded", error=err_msg)
            agy_checker.log_kit_event(
                "WARN",
                "vpn:all-failed",
                f"All {n_servers} Built-in VPN servers failed: {err_msg}",
                pdir=self.pdir,
            )
        return False

    def _apply_loaded_state(self, initial_wait=None):
        with self._lock:
            self._gen += 1
            if maintenance_mode():
                disable_for_maintenance(self.pdir)
                self._state = load_vpn_state(self.pdir)
                self._state_mtime = self._read_state_mtime()
                self._clear_active_tunnel(status="maintenance", error=MAINTENANCE_MESSAGE_EN)
                self._log(MAINTENANCE_MESSAGE_EN)
                return
            disable_if_previous_boot(self.pdir)
            self._state = load_vpn_state(self.pdir)
            self._state_mtime = self._read_state_mtime()
            if not self._state.get("enabled") or not self._state.get("servers"):
                self._clear_active_tunnel(status="off", error="")
                return

            deadline = (time.monotonic() + initial_wait) if initial_wait else None
            idx = int(self._state.get("active_index") or 0)

        ok = self._activate_with_fallback(
            start_idx=idx,
            reason="",
            verify_probe=False,
            deadline=deadline,
        )
        if not ok and deadline is not None and time.monotonic() >= deadline:
            with self._lock:
                self._degraded_retry_at = 0.0
                self._probe_requested = True
                self._wake_ev.set()

    def start(self, initial_wait=3.0):
        with self._lock:
            self._stop_ev.clear()
            cleanup_orphan_vpn_configs(self.pdir)
        self._apply_loaded_state(initial_wait=initial_wait)
        with self._lock:
            if maintenance_mode():
                self._stop_ev.set()
                return
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._monitor_loop, name="agy-vpn-supervisor", daemon=True
                )
                self._thread.start()

    def stop(self):
        with self._lock:
            self._gen += 1
            self._stop_ev.set()
            self._wake_ev.set()
        th = self._thread
        if th is not None and th.is_alive() and th is not threading.current_thread():
            th.join(timeout=2.0)
        with self._lock:
            self._clear_active_tunnel(status="off", error="")

    def reload(self):
        with self._lock:
            self._gen += 1
            self._cooldown_until.clear()
            self._degraded_retry_at = 0.0
        self._apply_loaded_state(initial_wait=None)
        return self.status()

    def status(self):
        with self._lock:
            rt = copy.deepcopy(self._runtime)
            rt["ok"] = True
            rt["supported"] = True
            rt["proxy_port"] = self.listen_port
            rt["maintenance"] = maintenance_mode()
            rt["maintenance_label"] = MAINTENANCE_LABEL if rt["maintenance"] else ""
            rt["tun_conflict"] = detect_tun_interface_ip()
            return rt

    def note_success(self):
        self._consec_failures = 0
        self._blocked_hits = 0

    def note_failure(self, reason=""):
        with self._lock:
            if not self._state.get("enabled"):
                return
            self._consec_failures += 1
            now = time.monotonic()
            if self._consec_failures >= 2 or (now - self._last_probe_at) >= 3.0:
                self._probe_requested = True
                self._wake_ev.set()

    def note_blocked(self, reason=""):
        with self._lock:
            if not self._state.get("enabled"):
                return
            self._blocked_hits += 1
            self._probe_requested = True
            self._wake_ev.set()

    def _failover(self, reason):
        with self._lock:
            servers = self._state.get("servers") or []
            if not self._state.get("enabled") or not servers:
                return False
            cur = int(self._state.get("active_index") or 0)
            self._cooldown_until[cur] = time.monotonic() + FAILURE_COOLDOWN_SEC
            if len(servers) == 1:
                next_idx = 0
            else:
                next_idx = (cur + 1) % len(servers)
            self._runtime["status"] = "switching"
            self._write_runtime()
            self._log(f"failing over from #{cur + 1} ({reason})")
            agy_checker.log_kit_event(
                "WARN",
                "vpn:failover",
                f"Switching Built-in VPN away from server #{cur + 1}: {reason}",
                pdir=self.pdir,
            )
        return self._activate_with_fallback(
            start_idx=next_idx,
            reason=reason,
            verify_probe=True,
        )

    def _monitor_loop(self):
        while not self._stop_ev.is_set():
            self._wake_ev.wait(timeout=1.0)
            self._wake_ev.clear()
            if self._stop_ev.is_set():
                break

            need_reload = False
            failover_reason = None
            need_probe = False
            reactive = False
            blocked_flag = False
            proxy_url = ""

            with self._lock:
                cur_mtime = self._read_state_mtime()
                if cur_mtime != self._state_mtime:
                    cand_state = load_vpn_state(self.pdir)
                    if (
                        self._state_signature(cand_state) == self._state_signature(self._state)
                        and (not cand_state.get("enabled") or (self._tunnel is not None and self._tunnel.is_alive()))
                    ):
                        self._state_mtime = cur_mtime
                    else:
                        self._cooldown_until.clear()
                        need_reload = True

                if not need_reload:
                    if not self._state.get("enabled") or not self._state.get("servers"):
                        continue

                    tun = self._tunnel
                    if tun is None or not tun.is_alive():
                        if self._runtime.get("status") == "degraded" and time.monotonic() < self._degraded_retry_at:
                            continue
                        failover_reason = "tunnel process exited" if tun is not None else "retrying degraded pool"
                    else:
                        now = time.monotonic()
                        need_probe = self._probe_requested or (now - self._last_probe_at >= self.watchdog_interval)
                        reactive = self._probe_requested
                        blocked_flag = self._blocked_hits > 0
                        self._probe_requested = False
                        proxy_url = tun.proxy_url

            if need_reload:
                self._apply_loaded_state(initial_wait=None)
                continue
            if failover_reason is not None:
                self._failover(failover_reason)
                continue

            if not need_probe or not proxy_url:
                continue

            st, ms, err = self._probe_fn(proxy_url, check_antigravity=(blocked_flag or reactive))
            failover_reason2 = None
            with self._lock:
                self._last_probe_at = time.monotonic()
                # Ensure state/tunnel didn't change mid-probe
                if self._tunnel is None or self._tunnel.proxy_url != proxy_url:
                    continue
                if st == "ok":
                    self._consec_failures = 0
                    self._blocked_hits = 0
                    if ms > 0:
                        self._runtime["active_ping_ms"] = ms
                        self._write_runtime()
                    continue
                if st == "blocked":
                    failover_reason2 = f"blocked ({err or 'HTTP 403'})"
                elif reactive or self._consec_failures >= 1:
                    failover_reason2 = err or f"probe {st}"
                else:
                    # Wait for one more strike on background idle probes to avoid transient jitter
                    self._consec_failures += 1
                    self._probe_requested = True
            if failover_reason2 is not None:
                self._failover(failover_reason2)


def _read_control_token(pdir=None):
    path = os.path.join(_proxy_dir(pdir), "proxy.token")
    try:
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                return f.read().strip()
    except OSError:
        pass
    return ""


def send_proxy_control(port, path="/_agy_vpn_status", timeout=5.0, pdir=None):
    """Query `127.0.0.1:<port>` directly for `/_agy_vpn_status` or `/_agy_vpn_reload`."""
    method = "POST" if path == "/_agy_vpn_reload" else "GET"
    tok = _read_control_token(pdir)
    hdrs = [
        f"{method} {path} HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
        "Connection: close",
    ]
    if method == "POST":
        hdrs.append("Content-Length: 0")
    if tok:
        hdrs.append(f"X-Agy-Token: {tok}")
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii"))
            buf = b""
            while True:
                chunk = s.recv(8192)
                if not chunk:
                    break
                buf += chunk
        if b"\r\n\r\n" not in buf:
            return None
        head, body = buf.split(b"\r\n\r\n", 1)
        status_line = head.split(b"\r\n", 1)[0]
        if b" 200 " not in status_line:
            return {"_http_status": status_line.decode("latin1", "replace")}
        return json.loads(body.decode("utf-8", "replace"))
    except Exception:
        return None


def sync_proxy_daemon(preferred_port=8899, pdir=None, timeout=6.0):
    """
    Reload Built-in VPN state on the running `agy_proxy.py` (or start/restart it if needed).
    Returns (ok, message, runtime_dict).
    """
    import agy_launcher

    pdir = _proxy_dir(pdir)
    is_default = (
        int(preferred_port) == agy_launcher.DEFAULT_PORT
        and os.path.abspath(pdir) == os.path.abspath(os.path.expanduser("~/.config/agy-proxy"))
    )
    port = agy_launcher.find_healthy_port(preferred_port, pdir, check_fallbacks=is_default)
    if port is not None:
        res = send_proxy_control(port, "/_agy_vpn_reload", timeout=timeout, pdir=pdir)
        if (
            isinstance(res, dict)
            and res.get("supported")
            and bool(res.get("maintenance")) == maintenance_mode()
        ):
            return True, f"Built-in VPN synced on 127.0.0.1:{port}.", res
        # Older or stale proxy instance -> restart cleanly
        pid_file = os.path.join(pdir, "proxy.pid")
        if os.path.isfile(pid_file):
            try:
                with open(pid_file, encoding="utf-8") as f:
                    raw = f.read().strip()
                if raw.isdigit():
                    old_pid = int(raw)
                    if sys.platform == "win32":
                        subprocess.run(
                            ["taskkill", "/PID", str(old_pid), "/T", "/F"],
                            capture_output=True,
                            **agy_checker._subprocess_flags(),
                        )
                    else:
                        import signal
                        os.kill(old_pid, signal.SIGTERM)
                    deadline = time.monotonic() + 2.5
                    while time.monotonic() < deadline and agy_launcher.is_proxy_healthy(port):
                        time.sleep(0.1)
            except Exception:
                pass

    proxy_script = agy_launcher.find_proxy_script(pdir)
    if not proxy_script:
        return False, "agy_proxy.py not found.", load_vpn_runtime(pdir)
    new_port, issue = agy_launcher.start_proxy_if_needed(
        proxy_script, preferred_port=preferred_port, proxy_dir=pdir, wait_timeout=max(timeout, 6.0)
    )
    if issue is not None:
        return False, issue.problem_en, load_vpn_runtime(pdir)
    res = send_proxy_control(new_port, "/_agy_vpn_status", timeout=3.0, pdir=pdir) or load_vpn_runtime(pdir)
    return True, f"Proxy & Built-in VPN ready on 127.0.0.1:{new_port}.", res


def activate_vpn_pool(
    servers,
    *,
    pdir=None,
    preferred_port=8899,
    base_text="",
    anti_dpi=False,
    active_index=0,
    reason="activated",
    config_source="",
):
    """Persist ranked servers into `vpn_state.json` and activate Built-in VPN on Antigravity's proxy port."""
    pdir = _proxy_dir(pdir)
    if maintenance_mode():
        return _maintenance_result(pdir)
    if not servers:
        return False, "No healthy servers to activate.", load_vpn_runtime(pdir)
    idx = max(0, min(int(active_index), len(servers) - 1))
    save_vpn_state(
        {
            "enabled": True,
            "active_index": idx,
            "anti_dpi": bool(anti_dpi),
            "base_text": base_text or "",
            "servers": list(servers),
            "last_switch_reason": reason,
            "config_source": str(config_source or ""),
        },
        pdir=pdir,
    )
    ok, msg, rt = sync_proxy_daemon(preferred_port=preferred_port, pdir=pdir, timeout=8.0)
    if not ok:
        return False, msg, rt
    if rt.get("status") == "connected":
        name = rt.get("active_name") or servers[idx].get("name") or "server"
        cc = rt.get("active_cc") or ""
        pport = rt.get("proxy_port") or preferred_port
        return True, f"Built-in VPN active on 127.0.0.1:{pport} -> {name} ({cc or '?'})", rt
    err = rt.get("last_error") or "could not connect to active server"
    return False, f"Built-in VPN could not connect: {err}", rt


def switch_vpn_server(index, pdir=None, preferred_port=8899):
    """Switch active server in `vpn_state.json` to `index` and reload proxy."""
    pdir = _proxy_dir(pdir)
    if maintenance_mode():
        return _maintenance_result(pdir)
    state = load_vpn_state(pdir)
    servers = state.get("servers") or []
    if not servers:
        return False, "No servers saved in Built-in VPN pool.", load_vpn_runtime(pdir)
    if not (0 <= int(index) < len(servers)):
        return False, f"Invalid server index: {index}", load_vpn_runtime(pdir)
    state["enabled"] = True
    state["active_index"] = int(index)
    state["last_switch_reason"] = "manual switch"
    save_vpn_state(state, pdir=pdir)
    return sync_proxy_daemon(preferred_port=preferred_port, pdir=pdir, timeout=8.0)


def failover_next_server(pdir=None, preferred_port=8899):
    """Advance to the next backup server in the pool and reload proxy."""
    pdir = _proxy_dir(pdir)
    state = load_vpn_state(pdir)
    servers = state.get("servers") or []
    if len(servers) < 2:
        return False, "No backup servers available in Built-in VPN pool.", load_vpn_runtime(pdir)
    next_idx = (int(state.get("active_index") or 0) + 1) % len(servers)
    return switch_vpn_server(next_idx, pdir=pdir, preferred_port=preferred_port)


def disable_builtin_vpn(pdir=None, preferred_port=8899):
    """Turn off Built-in VPN while keeping `agy_proxy.py` running in direct mode if active."""
    pdir = _proxy_dir(pdir)
    state = load_vpn_state(pdir)
    state["enabled"] = False
    state["last_switch_reason"] = "disabled by user"
    save_vpn_state(state, pdir=pdir)

    import agy_launcher

    is_default = (
        int(preferred_port) == agy_launcher.DEFAULT_PORT
        and os.path.abspath(pdir) == os.path.abspath(os.path.expanduser("~/.config/agy-proxy"))
    )
    port = agy_launcher.find_healthy_port(preferred_port, pdir, check_fallbacks=is_default)
    if port is not None:
        res = send_proxy_control(port, "/_agy_vpn_reload", timeout=4.0, pdir=pdir)
        if isinstance(res, dict) and res.get("supported"):
            return True, "Built-in VPN turned OFF (local Antigravity proxy stays active)."
    save_vpn_runtime(default_vpn_runtime(), pdir=pdir)
    return True, "Built-in VPN turned OFF."
