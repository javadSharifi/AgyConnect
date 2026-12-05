#!/usr/bin/env python3
"""
V2Ray / Proxy / Clean-IP Checker for Google Gemini, AI Studio, and Antigravity.

Pure Python 3.8+ standard library implementation (uses `xray` binary only when
testing V2Ray protocols such as VLESS/VMess/Trojan/Shadowsocks; direct
HTTP/SOCKS proxies and current-connection checks work with zero binaries).

Features:
- Multi-format parser: vless://, vmess://, trojan://, ss://, http(s)://,
  socks5(h)://, socks4(a)://, base64 subscriptions, subscription URLs, Xray JSON,
  and Cloudflare Clean IP lists (with a base config).
- Chained mode (you -> base -> candidate) & Simple mode (you -> candidate).
- Anti-DPI profile + pure-Python `FragProxy` TCP TLS-Hello fragmenter
  (supports PattN/PattNG multi-segment `finalmask` with stock Xray).
- Multi-stage detection:
  1. Google Gemini API reachability (`generativelanguage.googleapis.com`, 400 vs 403).
  2. Antigravity Cloud Code + auto-updater probes (401/200 vs 403).
  3. Exit IP, IPv4, Country, City, ISP, Datacenter & IPv6 classification.
  4. Optional signed-in Chromium CDP region check for AI Studio & Gemini Web.
"""
import base64
import concurrent.futures
import copy
import dataclasses
import datetime
import http.client
import io
import ipaddress
import json
import os
import platform
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
import urllib.request
import zipfile

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)


REACH_URL = "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1&key=x"

ANTIGRAVITY_PROBES = (
    {
        "name": "cloudcode-pa",
        "method": "POST",
        "url": "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
        "body": b"{}",
        "want": 401,
    },
    {
        "name": "daily-cloudcode-pa",
        "method": "POST",
        "url": "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
        "body": b"{}",
        "want": 401,
    },
    {
        "name": "daily-sandbox",
        "method": "POST",
        "url": "https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:loadCodeAssist",
        "body": b"{}",
        "want": 401,
    },
    {
        "name": "ag-updater",
        "method": "GET",
        "url": "https://antigravity-hub-auto-updater-974169037036.us-central1.run.app/",
        "body": None,
        "want": 200,
    },
)

UNSUPPORTED_COUNTRIES = {"IR", "CU", "KP", "SY", "RU", "BY", "CN", "HK", "MO"}
DATACENTER_HINTS = (
    "leaseweb", "hetzner", "digitalocean", "ovh", "vultr", "contabo",
    "linode", "akamai", "aws", "amazon", "google cloud", "azure", "choopa",
    "oracle", "scaleway", "upcloud", "m247", "datapacket", "cogent",
)
PRIVATE_CIDRS = [
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
]

FREE_CONFIG_REPO = "0xRadikal/Free-v2ray-Configs"
FREE_SOURCES = ("top100", "verified", "fast", "secure", "all", "heavy")

DEFAULT_FINALMASK = (
    '{"tcp": ['
    '{"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["0", "104", "1"], "delays": ["0"], "maxSplit": "0"}}, '
    '{"type": "fragment", "settings": {"packets": "1-1", "lengths": ["114", "1"], "delays": ["1"], "maxSplit": "11"}}'
    ']}'
)
DEFAULT_CIPHER_SUITES = (
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:"
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
)

DIRECT_PROXY_SCHEMES = ("http://", "https://", "socks5://", "socks5h://", "socks4://", "socks4a://")
V2RAY_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://")


class CheckerError(Exception):
    """Raised on configuration, parsing, or runtime checker errors."""


@dataclasses.dataclass
class AntiDpiProfile:
    enabled: bool = False
    finalmask: str = DEFAULT_FINALMASK
    fingerprint: str = "unsafe"
    alpn: str = "http/1.1"
    cipher_suites: str = DEFAULT_CIPHER_SUITES
    clean_ip: str = ""


@dataclasses.dataclass
class ConfigResult:
    index: int
    name: str
    link: str
    protocol: str
    status: str  # ok | blocked | error | reachable
    ms: int = 0
    antigravity: str = ""
    studio: str = ""
    gemini: str = ""
    ip: str = ""
    ipv4: str = ""
    country_code: str = ""
    country: str = ""
    city: str = ""
    isp: str = ""
    is_datacenter: bool = False
    is_ipv6: bool = False
    err: str = ""
    speed_kbps: float = 0.0

    def to_dict(self):
        return dataclasses.asdict(self)


def _proxy_dir(pdir=None):
    if pdir:
        return os.path.abspath(pdir)
    return os.path.abspath(
        os.environ.get("AGY_PROXY_DIR") or os.path.expanduser("~/.config/agy-proxy")
    )


_KIT_LOG_LOCK = threading.Lock()
_MAX_KIT_LOG_BYTES = 2 * 1024 * 1024


def get_kit_log_paths(pdir=None):
    """Return ordered list of log file paths (AGY_KIT_DIR/agy-kit.log first if set, plus pdir/agy-kit.log)."""
    explicit = (os.environ.get("AGY_LOG_FILE") or "").strip()
    if explicit:
        return [os.path.abspath(explicit)]
    paths = []
    kit_dir = (os.environ.get("AGY_KIT_DIR") or "").strip()
    if kit_dir and os.path.isdir(kit_dir):
        paths.append(os.path.join(os.path.abspath(kit_dir), "agy-kit.log"))
    p_log = os.path.join(_proxy_dir(pdir), "agy-kit.log")
    if p_log not in paths:
        paths.append(p_log)
    return paths


def log_kit_event(level, context, en_msg, extra_msg="", exc=None, pdir=None, **kwargs):
    """
    Append a timestamped log entry to agy-kit.log (rotates at 2 MB).
    Returns the primary log path written (or None).
    """
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [f"[{stamp}] [{level}] [{context}] {en_msg}"]
    note = extra_msg or kwargs.get("fa_msg") or ""
    if note:
        lines.append(f"  [NOTE] {note}")
    if exc is not None:
        if isinstance(exc, BaseException):
            tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)).strip()
            lines.append(f"  [DETAIL] {type(exc).__name__}: {exc}")
            if tb:
                for tb_ln in tb.splitlines():
                    lines.append(f"    {tb_ln}")
        else:
            lines.append(f"  [DETAIL] {exc}")
    payload = "\n".join(lines) + "\n"

    written = None
    with _KIT_LOG_LOCK:
        for path in get_kit_log_paths(pdir):
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                if os.path.isfile(path) and os.path.getsize(path) >= _MAX_KIT_LOG_BYTES:
                    os.replace(path, f"{path}.1")
                with open(path, "a", encoding="utf-8") as f:
                    f.write(payload)
                if written is None:
                    written = path
            except OSError:
                pass
    return written


def _subprocess_flags():
    if sys.platform == "win32" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def _find_system_ca_file(pdir=None):
    """Find OS root CA bundle, never picking agy-proxy's own local MITM ca.pem."""
    ca_dir_abs = os.path.abspath(os.path.join(_proxy_dir(pdir), "ca"))
    candidates = []
    dvp = ssl.get_default_verify_paths()
    if dvp.openssl_cafile:
        candidates.append(dvp.openssl_cafile)
    candidates.extend([
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/opt/homebrew/etc/openssl@3/cert.pem",
        "/usr/local/etc/openssl@3/cert.pem",
    ])
    for p in candidates:
        if not p or not os.path.isfile(p):
            continue
        if os.path.abspath(p).startswith(ca_dir_abs + os.sep):
            continue
        return p
    try:
        import certifi
        cp = certifi.where()
        if cp and os.path.isfile(cp):
            return cp
    except Exception:
        pass
    win_roots = os.path.join(_proxy_dir(pdir), "windows-roots.pem")
    if os.path.isfile(win_roots) and os.path.getsize(win_roots) > 0:
        return win_roots
    return None


def _build_tls_context(ca_file=None):
    ca = ca_file or _find_system_ca_file()
    if ca and os.path.isfile(ca):
        return ssl.create_default_context(cafile=ca)
    return ssl.create_default_context()


# ---------------------------------------------------------------------------
# Pure-Python Proxy Tunneling (Direct / SOCKS5 / SOCKS4 / HTTP(S) CONNECT)
# ---------------------------------------------------------------------------

def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("Unexpected EOF from proxy")
        buf.extend(chunk)
    return bytes(buf)


def _socks5_handshake(sock, host, port, username=None, password=None):
    if username is not None and password is not None:
        sock.sendall(b"\x05\x02\x00\x02")
    else:
        sock.sendall(b"\x05\x01\x00")
    ver, method = _recv_exact(sock, 2)
    if ver != 5:
        raise OSError(f"Invalid SOCKS5 version: {ver}")
    if method == 0x02:
        if username is None or password is None:
            raise OSError("SOCKS5 proxy requires authentication")
        u_b = username.encode("utf-8")
        p_b = password.encode("utf-8")
        sock.sendall(bytes([1, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        aver, status = _recv_exact(sock, 2)
        if aver != 1 or status != 0:
            raise OSError("SOCKS5 authentication failed")
    elif method != 0x00:
        raise OSError(f"Unsupported SOCKS5 auth method: {method}")

    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        if ip_obj.version == 4:
            addr_part = b"\x01" + ip_obj.packed
        else:
            addr_part = b"\x04" + ip_obj.packed
    except ValueError:
        h_b = host.encode("idna")
        if len(h_b) > 255:
            raise ValueError("Target hostname too long for SOCKS5")
        addr_part = bytes([3, len(h_b)]) + h_b

    sock.sendall(b"\x05\x01\x00" + addr_part + struct.pack("!H", int(port)))
    resp = _recv_exact(sock, 4)
    if resp[0] != 5:
        raise OSError(f"Invalid SOCKS5 reply version: {resp[0]}")
    if resp[1] != 0:
        err_map = {
            1: "general SOCKS server failure",
            2: "connection not allowed by ruleset",
            3: "network unreachable",
            4: "host unreachable",
            5: "connection refused",
            6: "TTL expired",
            7: "command not supported",
            8: "address type not supported",
        }
        raise OSError(f"SOCKS5 connect error: {err_map.get(resp[1], f'code {resp[1]}')}")
    atyp = resp[3]
    if atyp == 1:
        _recv_exact(sock, 6)
    elif atyp == 3:
        ln = _recv_exact(sock, 1)[0]
        _recv_exact(sock, ln + 2)
    elif atyp == 4:
        _recv_exact(sock, 18)


def _socks4_handshake(sock, host, port):
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        if ip_obj.version != 4:
            raise ValueError("IPv6 requires SOCKS4a domain fallback")
        sock.sendall(b"\x04\x01" + struct.pack("!H", int(port)) + ip_obj.packed + b"\x00")
    except ValueError:
        h_b = host.encode("idna")
        sock.sendall(b"\x04\x01" + struct.pack("!H", int(port)) + b"\x00\x00\x00\x01\x00" + h_b + b"\x00")
    resp = _recv_exact(sock, 8)
    if resp[1] != 90:
        raise OSError(f"SOCKS4 connect rejected (code {resp[1]})")


def _http_connect_handshake(sock, host, port, username=None, password=None):
    target = f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    if username is not None and password is not None:
        tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        lines.append(f"Proxy-Authorization: Basic {tok}")
    lines.append("Proxy-Connection: Keep-Alive")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))

    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 16384:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    if b"\r\n\r\n" not in buf:
        raise OSError("Incomplete HTTP CONNECT response from proxy")
    status_line = buf.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit() or int(parts[1]) != 200:
        raise OSError(f"HTTP proxy CONNECT failed: {status_line}")


_DOH_CACHE = {}
_DOH_LOCK = threading.Lock()
_DOH_ENDPOINTS = (
    ("1.1.1.1", "/dns-query"),
    ("8.8.8.8", "/resolve"),
)


def _is_resolvable_domain(host):
    """Return True if *host* is a non-local domain name suitable for DoH lookup."""
    h = (host or "").strip("[]").rstrip(".")
    if not h or h.lower() == "localhost" or "." not in h:
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        return True


def _resolve_doh(host, timeout=3.0):
    """Resolve *host* via DoH (1.1.1.1 / 8.8.8.8) using direct IPs (no system DNS)."""
    if not _is_resolvable_domain(host):
        return []
    key = host.strip("[]").rstrip(".").lower()
    now = time.monotonic()
    with _DOH_LOCK:
        cached = _DOH_CACHE.get(key)
        if cached and cached[0] > now:
            return list(cached[1])

    qname = urllib.parse.quote(key, safe="")
    ctx = _build_tls_context()
    per_try = max(1.0, min(float(timeout), 3.0))
    for rtype, rcode in (("A", 1), ("AAAA", 28)):
        for doh_ip, path_prefix in _DOH_ENDPOINTS:
            conn = None
            try:
                conn = http.client.HTTPSConnection(doh_ip, 443, timeout=per_try, context=ctx)
                conn.request(
                    "GET",
                    f"{path_prefix}?name={qname}&type={rtype}",
                    headers={"Accept": "application/dns-json", "User-Agent": "AgyConnect/1.0"},
                )
                resp = conn.getresponse()
                if resp.status != 200:
                    continue
                data = json.loads(resp.read(65536).decode("utf-8", "replace"))
                ips = []
                ttls = []
                for ans in data.get("Answer") or []:
                    if ans.get("type") != rcode:
                        continue
                    val = str(ans.get("data") or "").strip()
                    try:
                        ip_obj = ipaddress.ip_address(val)
                        ips.append(str(ip_obj))
                        if isinstance(ans.get("TTL"), (int, float)):
                            ttls.append(int(ans["TTL"]))
                    except ValueError:
                        continue
                if ips:
                    ttl = min(max(min(ttls) if ttls else 60, 30), 300)
                    with _DOH_LOCK:
                        _DOH_CACHE[key] = (time.monotonic() + ttl, list(ips))
                    return ips
            except Exception:
                continue
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
    return []


def _create_connection_with_doh(host, port, timeout=10.0):
    """Connect via system DNS first; on socket.gaierror (e.g. Errno 11001), fall back to DoH."""
    port = int(port)
    try:
        return socket.create_connection((host, port), timeout=timeout)
    except socket.gaierror as orig_err:
        ips = _resolve_doh(host, timeout=min(3.0, max(1.0, float(timeout))))
        if not ips:
            raise orig_err
        last_exc = orig_err
        for ip in ips:
            try:
                return socket.create_connection((ip, port), timeout=timeout)
            except OSError as exc:
                last_exc = exc
        raise last_exc


def open_proxy_tunnel(proxy_url, target_host, target_port, timeout=10.0, tls_ctx=None):
    """Open a raw TCP socket to target_host:target_port directly or via proxy_url."""
    if not proxy_url:
        sock = _create_connection_with_doh(target_host, int(target_port), timeout=timeout)
        sock.settimeout(timeout)
        return sock

    norm = proxy_url if "://" in proxy_url else f"http://{proxy_url}"
    u = urllib.parse.urlsplit(norm)
    scheme = (u.scheme or "").lower()
    phost = u.hostname
    if not phost:
        raise ValueError(f"Invalid proxy URL: {proxy_url!r}")
    default_ports = {"http": 80, "https": 443, "socks5": 1080, "socks5h": 1080, "socks4": 1080, "socks4a": 1080}
    if scheme not in default_ports:
        raise ValueError(f"Unsupported proxy scheme: {scheme}")
    pport = u.port or default_ports[scheme]
    user = urllib.parse.unquote(u.username) if u.username is not None else None
    pw = urllib.parse.unquote(u.password) if u.password is not None else None

    sock = _create_connection_with_doh(phost, pport, timeout=timeout)
    sock.settimeout(timeout)
    try:
        if scheme == "https":
            ctx = tls_ctx or _build_tls_context()
            sock = ctx.wrap_socket(sock, server_hostname=phost)
            sock.settimeout(timeout)
        if scheme in ("socks5", "socks5h"):
            _socks5_handshake(sock, target_host, target_port, user, pw)
        elif scheme in ("socks4", "socks4a"):
            _socks4_handshake(sock, target_host, target_port)
        else:
            _http_connect_handshake(sock, target_host, target_port, user, pw)
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def proxy_http_request(
    proxy_url,
    method,
    url,
    body=None,
    headers=None,
    timeout=10.0,
    ca_file=None,
    max_redirects=5,
    max_bytes=2 * 1024 * 1024,
):
    """
    Execute an HTTP/HTTPS request directly or through proxy_url without
    consulting environment HTTP_PROXY/HTTPS_PROXY variables.

    ``max_bytes`` caps the response body so API probes cannot balloon memory
    (default 2 MiB). Pass ``None`` or ``0`` for binary downloads such as the
    Xray-core archive, which is far bigger than 2 MiB.

    Returns (status_code, final_url, headers_dict, body_bytes, elapsed_ms).
    """
    cur_url = url
    cur_method = method.upper()
    cur_body = body
    t0 = time.monotonic()
    ctx = _build_tls_context(ca_file=ca_file)

    for _ in range(max_redirects + 1):
        u = urllib.parse.urlsplit(cur_url)
        scheme = u.scheme.lower()
        if scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"Invalid URL: {cur_url!r}")
        host = u.hostname
        port = u.port or (443 if scheme == "https" else 80)
        path = u.path or "/"
        if u.query:
            path = f"{path}?{u.query}"

        remaining = max(0.5, timeout - (time.monotonic() - t0))
        sock = open_proxy_tunnel(proxy_url, host, port, timeout=remaining, tls_ctx=ctx)
        conn = None
        try:
            if scheme == "https":
                sock = ctx.wrap_socket(sock, server_hostname=host)
                sock.settimeout(remaining)
                conn = http.client.HTTPSConnection(host, port, timeout=remaining, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=remaining)
            conn.sock = sock
            req_headers = {"User-Agent": "AgyConnect/1.0", "Connection": "close"}
            if headers:
                req_headers.update(headers)
            conn.request(cur_method, path, body=cur_body, headers=req_headers)
            resp = conn.getresponse()
            if max_bytes is None or max_bytes <= 0:
                resp_body = resp.read()
            else:
                resp_body = resp.read(max_bytes)
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            else:
                try:
                    sock.close()
                except Exception:
                    pass

        if status in (301, 302, 303, 307, 308) and "location" in resp_headers:
            loc = urllib.parse.urljoin(cur_url, resp_headers["location"])
            cur_url = loc
            if status in (301, 302, 303) and cur_method not in ("GET", "HEAD"):
                cur_method = "GET"
                cur_body = None
            continue

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return status, cur_url, resp_headers, resp_body, elapsed_ms

    raise OSError(f"Too many redirects for {url}")


SPEED_PROBE_URLS = (
    "https://speed.cloudflare.com/__down?bytes=262144",
    "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js",
)


def clean_proxy_env(base_env=None):
    """Return a subprocess env copy with proxy variables removed to avoid self-loops."""
    env = dict(base_env if base_env is not None else os.environ)
    for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        env.pop(k, None)
    return env


def measure_download_speed(proxy_url, urls=None, max_bytes=262144, timeout=8.0, ca_file=None):
    """
    Measure real download speed and TTFB through `proxy_url`.
    Returns dict: {ok, speed_kbps, ttfb_ms, elapsed_ms, bytes, url, error}.
    """
    probe_urls = tuple(urls or SPEED_PROBE_URLS)
    ctx = _build_tls_context(ca_file=ca_file)
    last_err = "no probe URLs"
    for url in probe_urls:
        cur_url = url
        t0 = time.monotonic()
        try:
            for _ in range(4):
                u = urllib.parse.urlsplit(cur_url)
                scheme = u.scheme.lower()
                if scheme not in ("http", "https") or not u.hostname:
                    raise ValueError(f"Invalid probe URL: {cur_url!r}")
                host = u.hostname
                port = u.port or (443 if scheme == "https" else 80)
                path = u.path or "/"
                if u.query:
                    path = f"{path}?{u.query}"

                remaining = max(0.5, timeout - (time.monotonic() - t0))
                sock = open_proxy_tunnel(proxy_url, host, port, timeout=remaining, tls_ctx=ctx)
                conn = None
                try:
                    if scheme == "https":
                        sock = ctx.wrap_socket(sock, server_hostname=host)
                        sock.settimeout(remaining)
                        conn = http.client.HTTPSConnection(host, port, timeout=remaining, context=ctx)
                    else:
                        conn = http.client.HTTPConnection(host, port, timeout=remaining)
                    conn.sock = sock
                    t_req = time.monotonic()
                    conn.request(
                        "GET",
                        path,
                        headers={
                            "User-Agent": "AgyConnect/1.0",
                            "Accept-Encoding": "identity",
                            "Connection": "close",
                        },
                    )
                    resp = conn.getresponse()
                    t_ttfb = time.monotonic()
                    status = resp.status
                    if status in (301, 302, 303, 307, 308):
                        loc = resp.getheader("Location")
                        if loc:
                            cur_url = urllib.parse.urljoin(cur_url, loc)
                            continue
                    if status not in (200, 206):
                        last_err = f"HTTP {status}"
                        break

                    total = 0
                    while total < max_bytes:
                        left = timeout - (time.monotonic() - t0)
                        if left <= 0:
                            break
                        if conn.sock is not None:
                            conn.sock.settimeout(max(0.25, left))
                        chunk = resp.read(min(16384, max_bytes - total))
                        if not chunk:
                            break
                        total += len(chunk)
                    t_end = time.monotonic()
                    if total < 256:
                        last_err = f"too few bytes ({total})"
                        break
                    ttfb_ms = max(1, int((t_ttfb - t_req) * 1000))
                    total_s = max(0.02, t_end - t_req)
                    elapsed_ms = max(1, int(total_s * 1000))
                    speed_kbps = round((total * 8.0 / 1000.0) / total_s, 1)
                    return {
                        "ok": True,
                        "speed_kbps": speed_kbps,
                        "ttfb_ms": ttfb_ms,
                        "elapsed_ms": elapsed_ms,
                        "bytes": total,
                        "url": cur_url,
                        "error": "",
                    }
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
                    else:
                        try:
                            sock.close()
                        except Exception:
                            pass
        except Exception as exc:
            last_err = _shorten(str(exc))
    return {
        "ok": False,
        "speed_kbps": 0.0,
        "ttfb_ms": 0,
        "elapsed_ms": 0,
        "bytes": 0,
        "url": "",
        "error": last_err,
    }


# ---------------------------------------------------------------------------
# V2Ray Share Link & Base Config Parsing
# ---------------------------------------------------------------------------

def decode_b64(text):
    s = "".join((text or "").strip().split()).rstrip("=")
    if not s:
        raise ValueError("empty base64")
    pad = "=" * ((4 - len(s) % 4) % 4)
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return fn((s + pad).encode("ascii"))
        except Exception:
            pass
    raise ValueError("invalid base64")


def _split_list(val):
    return [x.strip() for x in (val or "").split(",") if x.strip()]


def _qv(query_dict, *names):
    for name in names:
        for k, vals in query_dict.items():
            if k.lower() == name.lower() and vals and vals[0].strip():
                return vals[0].strip()
    return ""


def _build_stream(network, security, q):
    net = (network or "tcp").strip().lower()
    sec = (security or "none").strip().lower() or "none"
    host = _qv(q, "host")
    path = _qv(q, "path")

    stream = {"network": net, "security": sec}
    if net in ("tcp", "raw"):
        stream["network"] = "tcp"
    elif net == "ws":
        ws = {"path": path}
        if host:
            ws["host"] = host
        stream["wsSettings"] = ws
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": path, "host": host}
    elif net in ("xhttp", "splithttp"):
        stream["network"] = "xhttp"
        stream["xhttpSettings"] = {"path": path, "host": host, "mode": _qv(q, "mode") or "auto"}
    elif net == "grpc":
        stream["grpcSettings"] = {
            "serviceName": _qv(q, "serviceName") or path,
            "multiMode": _qv(q, "mode") == "multi",
        }
    else:
        raise ValueError(f"unsupported transport {net}")

    fm = _qv(q, "fm", "finalmask")
    if fm:
        try:
            stream["finalmask"] = json.loads(fm)
        except Exception as exc:
            raise ValueError(f"invalid finalmask JSON in link: {exc}") from exc

    fp = _qv(q, "fp", "fingerprint") or "chrome"
    if sec == "tls":
        tls = {
            "serverName": _qv(q, "sni") or host,
            "fingerprint": fp,
            "allowInsecure": _qv(q, "allowInsecure", "insecure") == "1",
        }
        alpn = _qv(q, "alpn")
        if alpn:
            tls["alpn"] = _split_list(alpn)
        ciphers = _qv(q, "ciphers", "cipherSuites", "cipher_suites", "cs")
        if ciphers:
            tls["cipherSuites"] = ciphers
        stream["tlsSettings"] = tls
    elif sec == "reality":
        stream["realitySettings"] = {
            "serverName": _qv(q, "sni"),
            "fingerprint": fp,
            "publicKey": _qv(q, "pbk"),
            "shortId": _qv(q, "sid"),
            "spiderX": _qv(q, "spx"),
        }
    elif sec in ("", "none"):
        stream["security"] = "none"
    else:
        raise ValueError(f"unsupported security {sec}")
    return stream


def _parse_url_style(proto, link):
    u = urllib.parse.urlsplit(link)
    host = (u.hostname or "").strip()
    try:
        port = u.port
    except ValueError:
        port = None
    user = urllib.parse.unquote(u.username or "")
    if not host or not port or not user:
        raise ValueError("bad host/port/user")
    q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    stream = _build_stream(_qv(q, "type"), _qv(q, "security"), q)
    if proto == "vless":
        settings = {
            "address": host,
            "port": port,
            "id": user,
            "encryption": _qv(q, "encryption") or "none",
            "flow": _qv(q, "flow"),
        }
    else:
        settings = {
            "address": host,
            "port": port,
            "password": user,
        }
    name = urllib.parse.unquote(u.fragment or "")
    return name, {"protocol": proto, "settings": settings, "streamSettings": stream}


def _parse_vmess(b64_part):
    raw = decode_b64(b64_part)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("invalid vmess JSON")

    def s(k):
        val = data.get(k)
        if val is None:
            return ""
        if isinstance(val, (int, float)):
            return str(int(val)) if float(val).is_integer() else str(val)
        return str(val)

    try:
        port = int(s("port"))
    except ValueError as exc:
        raise ValueError("bad vmess port") from exc
    if not s("add") or not s("id"):
        raise ValueError("bad vmess fields")

    q = {
        "host": [s("host")],
        "path": [s("path")],
        "sni": [s("sni")],
        "alpn": [s("alpn")],
        "fp": [s("fp")],
        "serviceName": [s("path")],
        "fm": [s("fm")],
        "finalmask": [s("finalmask")],
        "ciphers": [s("ciphers") or s("cipherSuites")],
    }
    sec = "tls" if s("tls") == "tls" else ""
    stream = _build_stream(s("net"), sec, q)
    settings = {
        "address": s("add"),
        "port": port,
        "id": s("id"),
        "security": s("scy") or "auto",
    }
    return s("ps"), {"protocol": "vmess", "settings": settings, "streamSettings": stream}


def _parse_ss(link):
    body = link[len("ss://"):]
    body, _, frag = body.partition("#")
    name = urllib.parse.unquote(frag)
    body, _, query = body.partition("?")
    if query:
        q = urllib.parse.parse_qs(query, keep_blank_values=True)
        if _qv(q, "plugin"):
            raise ValueError("ss plugin not supported")
    if "@" not in body:
        body = decode_b64(body).decode("utf-8")
    userinfo, sep, hostport = body.partition("@")
    if not sep:
        raise ValueError("bad ss link")
    if ":" not in userinfo:
        userinfo = decode_b64(userinfo).decode("utf-8")
    else:
        userinfo = urllib.parse.unquote(userinfo)
    method, sep2, password = userinfo.partition(":")
    if not sep2:
        raise ValueError("bad ss userinfo")
    hostport = hostport.rstrip("/")
    idx = hostport.rfind(":")
    if idx < 0:
        raise ValueError("bad ss host:port")
    host = hostport[:idx].strip("[]")
    port = int(hostport[idx + 1:])
    return name, {
        "protocol": "shadowsocks",
        "settings": {"address": host, "port": port, "method": method, "password": password},
        "streamSettings": {"network": "tcp", "security": "none"},
    }


def is_direct_proxy_url(text):
    low = (text or "").strip().lower()
    return low.startswith(DIRECT_PROXY_SCHEMES)


def parse_link(link):
    """
    Parse a share link (vless/vmess/trojan/ss) or direct proxy URL
    (http/https/socks5/socks4) -> (name, outbound_or_proxy_dict).
    """
    s = (link or "").strip()
    if "://" not in s:
        raise ValueError("not a share link or proxy URL")
    scheme = s.split("://", 1)[0].lower()
    if f"{scheme}://" in DIRECT_PROXY_SCHEMES:
        u = urllib.parse.urlsplit(s)
        if not u.hostname:
            raise ValueError(f"missing host in proxy URL: {s!r}")
        name = urllib.parse.unquote(u.fragment or "") or f"{u.hostname}:{u.port or ''}".rstrip(":")
        clean_url = urllib.parse.urlunsplit((u.scheme.lower(), u.netloc, "", "", ""))
        return name, {"_direct_proxy": clean_url, "protocol": scheme}
    if scheme == "vmess":
        return _parse_vmess(s[len("vmess://"):])
    if scheme in ("vless", "trojan"):
        return _parse_url_style(scheme, s)
    if scheme == "ss":
        return _parse_ss(s)
    raise ValueError(f"unsupported protocol {scheme}")


def is_ip_addr(s):
    try:
        ipaddress.ip_address((s or "").strip("[]"))
        return True
    except ValueError:
        return False


def parse_clean_ip_token(token):
    """Parse `1.2.3.4` or `1.2.3.4:443` or `[2606:4700::1]:443` -> (ip, port) or None."""
    s = (token or "").strip()
    if not s:
        return None
    if is_ip_addr(s):
        return s.strip("[]"), 0
    if s.startswith("[") and "]:" in s:
        host, _, port_s = s[1:].partition("]:")
        if is_ip_addr(host) and port_s.isdigit() and 1 <= int(port_s) <= 65535:
            return host, int(port_s)
        return None
    if s.count(":") == 1:
        host, port_s = s.split(":", 1)
        if is_ip_addr(host) and port_s.isdigit() and 1 <= int(port_s) <= 65535:
            return host, int(port_s)
    return None


def extract_links(text, shuffle=False, allow_bare_ips=False):
    """
    Extract deduplicated share links / proxy URLs (and optionally bare IPs)
    from plain text or base64 subscription text, ignoring `#` / `//` / `;` comments.
    """
    raw = (text or "").strip()
    if not raw:
        return []
    # Strip full-line comments before checking for links or base64
    non_comment_lines = [
        ln for ln in raw.splitlines()
        if ln.strip() and not ln.lstrip().startswith(("#", "//", ";"))
    ]
    cleaned = "\n".join(non_comment_lines).strip()
    if not cleaned:
        return []
    if "://" not in cleaned and not any(parse_clean_ip_token(tok) for tok in cleaned.split()[:5]):
        try:
            cleaned = decode_b64(cleaned).decode("utf-8", "replace")
        except Exception:
            pass

    seen = set()
    out = []
    valid_schemes = V2RAY_SCHEMES + DIRECT_PROXY_SCHEMES
    for ln in cleaned.splitlines():
        if not ln.strip() or ln.lstrip().startswith(("#", "//", ";")):
            continue
        for tok in ln.split():
            low = tok.lower()
            is_link = any(low.startswith(sc) for sc in valid_schemes)
            is_ip = allow_bare_ips and (parse_clean_ip_token(tok) is not None)
            if not is_link and not is_ip:
                continue
            key = tok.split("#", 1)[0]
            if key in seen:
                continue
            seen.add(key)
            out.append(tok)
    if shuffle and len(out) > 1:
        random.shuffle(out)
    return out


CONFIGS_TEMPLATE = """# =====================================================================
# AgyConnect — V2Ray / Proxy / Clean IP Configs List
# =====================================================================
# Paste your configs below (one per line), save the file, then choose
# option [4] -> [1] in the Control Center (Start-Mac / Start-Linux / Start-Windows).
#
# Supported formats:
#   - V2Ray links: vless://...  vmess://...  trojan://...  ss://...
#   - Direct proxies: socks5://127.0.0.1:1080  http://user:pass@host:port
#   - A base64 subscription blob or https://... subscription URL
#   - Cloudflare Clean IPs (when paired with a Base config): e.g. 188.114.97.6
#
# Lines starting with '#' are ignored.
# =====================================================================
"""


def ensure_configs_file(path):
    """Create configs.txt with usage comments if it does not exist yet."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:
            f.write(CONFIGS_TEMPLATE)
    return path


def count_configs_in_file(path, allow_bare_ips=True):
    """Return number of valid config/proxy/IP entries inside a file (0 if missing/empty)."""
    if not path or not os.path.isfile(path):
        return 0
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return len(extract_links(f.read(), allow_bare_ips=allow_bare_ips))
    except OSError:
        return 0


# ---------------------------------------------------------------------------
# Base Config, Chain Builder, and Classic Xray Layout
# ---------------------------------------------------------------------------

def _endpoint(outbound):
    settings = outbound.get("settings")
    if not isinstance(settings, dict):
        return None
    for k in ("vnext", "servers"):
        lst = settings.get(k)
        if isinstance(lst, list) and lst and isinstance(lst[0], dict):
            return lst[0]
    return settings


def addr_port(outbound):
    ep = _endpoint(outbound)
    if not isinstance(ep, dict):
        return "", 0
    addr = str(ep.get("address") or "")
    try:
        port = int(ep.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    return addr, port


def set_addr(outbound, addr, port=0):
    """Point outbound at addr:port while preserving original domain in SNI/Host."""
    ep = _endpoint(outbound)
    if not isinstance(ep, dict):
        return
    old = str(ep.get("address") or "")
    if old and not is_ip_addr(old) and old != addr:
        ss = outbound.get("streamSettings")
        if isinstance(ss, dict):
            tls = ss.get("tlsSettings")
            if isinstance(tls, dict) and not tls.get("serverName"):
                tls["serverName"] = old
            for k in ("wsSettings", "httpupgradeSettings", "xhttpSettings"):
                tr = ss.get(k)
                if isinstance(tr, dict) and not tr.get("host"):
                    tr["host"] = old
    ep["address"] = addr
    if port and port > 0:
        ep["port"] = int(port)


def dialer_of(outbound):
    ss = outbound.get("streamSettings")
    if isinstance(ss, dict):
        so = ss.get("sockopt")
        if isinstance(so, dict):
            val = so.get("dialerProxy")
            if isinstance(val, str):
                return val
    return ""


@dataclasses.dataclass
class BaseConfig:
    outs: list
    exit_tag: str

    def entry_hops(self):
        return [o for o in self.outs if not dialer_of(o)]


def parse_base(text):
    """Parse a share link, full Xray JSON, outbound JSON, or outbounds array."""
    s = (text or "").strip()
    if not s:
        raise CheckerError("Base config is empty.")
    if not s.startswith("{") and not s.startswith("["):
        _, out = parse_link(s)
        if "_direct_proxy" in out:
            raise CheckerError("Base config must be a V2Ray link or Xray JSON.")
        out["tag"] = "base"
        return BaseConfig(outs=[out], exit_tag="base")

    try:
        raw = json.loads(s)
    except Exception as exc:
        raise CheckerError(f"Invalid JSON in base config: {exc}") from exc

    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        if isinstance(raw.get("outbounds"), list):
            items = raw["outbounds"]
        elif "protocol" in raw:
            items = [raw]
        else:
            items = []
    else:
        items = []

    outs = []
    for idx, o in enumerate(items):
        if not isinstance(o, dict):
            continue
        proto = o.get("protocol")
        if proto in ("freedom", "blackhole", "dns", "loopback", None):
            continue
        oc = copy.deepcopy(o)
        if not oc.get("tag"):
            oc["tag"] = f"out-{idx}"
        outs.append(oc)

    if not outs:
        raise CheckerError("No proxy outbounds found in JSON.")
    return BaseConfig(outs=outs, exit_tag=str(outs[0]["tag"]))


def chain_outbounds(base, free_outbound=None):
    """Build outbounds for `base` alone or `client -> base -> free -> internet`."""
    def _tag(t):
        t = str(t)
        return t if t.startswith("chain-") else f"chain-{t}"

    outs = []
    exit_tagged = _tag(base.exit_tag)
    for o in base.outs:
        c = copy.deepcopy(o)
        c["tag"] = _tag(c["tag"])
        d = dialer_of(c)
        if d:
            c["streamSettings"]["sockopt"]["dialerProxy"] = _tag(d)
        if c["tag"] == exit_tagged:
            outs.insert(0, c)
        else:
            outs.append(c)

    if free_outbound is None:
        return outs

    f = copy.deepcopy(free_outbound)
    ss = f.setdefault("streamSettings", {})
    so = ss.setdefault("sockopt", {})
    so["dialerProxy"] = exit_tagged
    f["tag"] = "proxy"
    return [f] + outs


def to_classic(outbound):
    """Rewrite flat outbound settings into classic Xray vnext/servers layout."""
    s = outbound.get("settings")
    if not isinstance(s, dict) or "vnext" in s or "servers" in s:
        return outbound
    addr = s.get("address")
    port = s.get("port")
    proto = outbound.get("protocol")
    if proto == "vless":
        u = {"id": s.get("id"), "encryption": s.get("encryption") or "none", "email": "t@t.tt"}
        if s.get("flow"):
            u["flow"] = s["flow"]
        outbound["settings"] = {"vnext": [{"address": addr, "port": port, "users": [u]}]}
    elif proto == "vmess":
        outbound["settings"] = {
            "vnext": [{
                "address": addr,
                "port": port,
                "users": [{"id": s.get("id"), "alterId": 0, "security": s.get("security") or "auto", "email": "t@t.tt"}],
            }]
        }
    elif proto == "trojan":
        outbound["settings"] = {"servers": [{"address": addr, "port": port, "password": s.get("password")}]}
    elif proto == "shadowsocks":
        outbound["settings"] = {
            "servers": [{"address": addr, "port": port, "method": s.get("method"), "password": s.get("password")}]
        }
    return outbound


# ---------------------------------------------------------------------------
# Anti-DPI Profile & Pure-Python FragProxy (finalmask fragmenter)
# ---------------------------------------------------------------------------

def _list_value(mapping, sep, *keys):
    for k, v in (mapping or {}).items():
        if k.lower() not in [x.lower() for x in keys]:
            continue
        if isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, list):
            parts = [str(e).strip() for e in v if isinstance(e, str) and e.strip()]
            if parts:
                return sep.join(parts)
    return ""


def extract_profile(text):
    """Extract Anti-DPI settings (finalmask, fingerprint, alpn, cipherSuites) from a config."""
    b = parse_base(text)
    prof = AntiDpiProfile(enabled=True, finalmask="", fingerprint="", alpn="", cipher_suites="")
    found = False
    hops = b.entry_hops() or b.outs
    for o in hops:
        ss = o.get("streamSettings")
        if not isinstance(ss, dict):
            continue
        if ss.get("finalmask") is not None:
            prof.finalmask = json.dumps(ss["finalmask"], separators=(",", ":"))
            found = True
        for k in ("tlsSettings", "realitySettings"):
            t = ss.get(k)
            if not isinstance(t, dict):
                continue
            fp = _list_value(t, ":", "fingerprint", "fp")
            if fp:
                prof.fingerprint = fp
                if fp == "unsafe":
                    found = True
            alpn = _list_value(t, ",", "alpn")
            if alpn:
                prof.alpn = alpn
                found = True
            ciphers = _list_value(t, ":", "cipherSuites", "ciphers", "cipher_suites", "cipherSuite")
            if ciphers:
                prof.cipher_suites = ciphers
                found = True
    if not found:
        raise CheckerError("No anti-DPI parameters (finalmask / cipherSuites / alpn / unsafe fp) found in config.")
    return prof


def apply_profile(entries, profile):
    """Apply AntiDpiProfile settings to entry-hop outbounds in place."""
    if profile is None or not profile.enabled:
        return
    mask_obj = None
    if (profile.finalmask or "").strip():
        try:
            mask_obj = json.loads(profile.finalmask)
        except Exception as exc:
            raise CheckerError(f"Invalid finalmask JSON: {exc}") from exc

    for o in entries:
        ss = o.setdefault("streamSettings", {})
        if (profile.clean_ip or "").strip():
            set_addr(o, profile.clean_ip.strip(), 0)
        if ss.get("security") == "tls":
            tls = ss.setdefault("tlsSettings", {})
            if profile.fingerprint:
                tls["fingerprint"] = profile.fingerprint
            alpn_list = _split_list(profile.alpn)
            if alpn_list:
                tls["alpn"] = alpn_list
            if profile.cipher_suites:
                tls["cipherSuites"] = profile.cipher_suites.strip()
        if mask_obj is not None:
            ss["finalmask"] = copy.deepcopy(mask_obj)


@dataclasses.dataclass
class FragCfg:
    hello: bool
    p_from: int
    p_to: int
    len_min: list
    len_max: list
    del_min: list
    del_max: list
    split_min: int
    split_max: int


def _parse_range(val):
    if val is None:
        return 0, 0
    if isinstance(val, (int, float)):
        v = int(val)
        return v, v
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return 0, 0
        a, sep, b = s.partition("-")
        lo = int(a.strip())
        hi = int(b.strip()) if sep else lo
        return (hi, lo) if hi < lo else (lo, hi)
    raise CheckerError(f"Invalid range value: {val!r}")


def _range_list(settings, plural, single):
    lst = settings.get(plural)
    if isinstance(lst, list) and lst:
        mins, maxs = [], []
        for item in lst:
            lo, hi = _parse_range(item)
            mins.append(lo)
            maxs.append(hi)
        return mins, maxs
    lo, hi = _parse_range(settings.get(single))
    return [lo], [hi]


def parse_finalmask(raw):
    """Parse PattN/PattNG `finalmask` JSON (`{"tcp":[{"type":"fragment","settings":{...}}]}`)."""
    if not isinstance(raw, dict):
        raise CheckerError("finalmask must be a JSON object")
    out = []
    for mk in raw.get("tcp") or []:
        if not isinstance(mk, dict):
            continue
        mtype = mk.get("type")
        if mtype != "fragment":
            raise CheckerError(f"Unsupported finalmask type {mtype!r} (only 'fragment' is supported)")
        st = mk.get("settings") or {}
        hello = False
        p_from, p_to = 0, 0
        pkts = st.get("packets")
        if isinstance(pkts, str):
            if pkts.strip().lower() == "tlshello":
                hello, p_from, p_to = True, 0, 1
            else:
                p_from, p_to = _parse_range(pkts)
        elif isinstance(pkts, (int, float)):
            p_from = p_to = int(pkts)
        if not hello and p_from == 0:
            raise CheckerError("finalmask packets cannot be 0 or empty")
        len_min, len_max = _range_list(st, "lengths", "length")
        if len_min[-1] == 0:
            raise CheckerError("finalmask last length cannot be 0")
        del_min, del_max = _range_list(st, "delays", "delay")
        split_min, split_max = _parse_range(st.get("maxSplit"))
        out.append(FragCfg(hello, p_from, p_to, len_min, len_max, del_min, del_max, split_min, split_max))
    return out


def _between(lo, hi):
    return lo if hi <= lo else random.randint(lo, hi)


def _pick(mins, maxs, idx):
    i = min(idx, len(mins) - 1)
    return mins[i], maxs[i]


class FragWriter:
    """Fragments TLS ClientHello records and/or initial TCP writes."""

    def __init__(self, cfg, downstream):
        self.cfg = cfg
        self.w = downstream
        self.count = 0

    def write(self, data):
        self.count += 1
        c = self.cfg
        if c.hello:
            if self.count != 1 or len(data) <= 5 or data[0] != 22:
                return self.w.write(data)
            rec_len = 5 + ((data[3] << 8) | data[4])
            if len(data) < rec_len:
                return self.w.write(data)
            payload = data[5:rec_len]
            merge = (len(c.del_max) == 1 and c.del_max[0] == 0)
            max_split = _between(c.split_min, c.split_max)
            merged = bytearray()
            pos = 0
            n = 0
            while True:
                lo, hi = _pick(c.len_min, c.len_max, n)
                end = pos + _between(lo, hi)
                if end > len(payload) or (max_split > 0 and n + 1 >= max_split):
                    end = len(payload)
                seg_len = end - pos
                rec = data[:3] + bytes([(seg_len >> 8) & 0xFF, seg_len & 0xFF]) + payload[pos:end]
                pos = end
                if merge:
                    merged.extend(rec)
                else:
                    self.w.write(rec)
                    dlo, dhi = _pick(c.del_min, c.del_max, n)
                    if dhi > 0:
                        time.sleep(_between(dlo, dhi) / 1000.0)
                n += 1
                if pos == len(payload):
                    if merged:
                        self.w.write(bytes(merged))
                    if len(data) > rec_len:
                        self.w.write(data[rec_len:])
                    return len(data)

        if c.p_from != 0 and (self.count < c.p_from or self.count > c.p_to):
            return self.w.write(data)
        max_split = _between(c.split_min, c.split_max)
        pos = 0
        n = 0
        while pos < len(data):
            lo, hi = _pick(c.len_min, c.len_max, n)
            end = pos + _between(lo, hi)
            if end > len(data) or (max_split > 0 and n + 1 >= max_split):
                end = len(data)
            self.w.write(data[pos:end])
            pos = end
            dlo, dhi = _pick(c.del_min, c.del_max, n)
            if dhi > 0:
                time.sleep(_between(dlo, dhi) / 1000.0)
            n += 1
        return len(data)


class _SocketSink:
    def __init__(self, sock):
        self._sock = sock

    def write(self, data):
        self._sock.sendall(data)
        return len(data)


def chain_writers(cfgs, sink):
    w = sink
    for cfg in reversed(cfgs):
        w = FragWriter(cfg, w)
    return w


class FragProxy:
    """Local TCP forwarder applying finalmask fragment rules in front of an entry hop."""

    def __init__(self, target_host, target_port, cfgs, max_conns=128):
        self.target_host = target_host
        self.target_port = int(target_port)
        self.cfgs = cfgs
        self._srv = None
        self.port = 0
        self._stop = False
        self._thread = None
        self._sem = threading.BoundedSemaphore(max_conns)

    def start(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(64)
        srv.settimeout(0.5)
        self._srv = srv
        self.port = srv.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def _accept_loop(self):
        while not self._stop:
            try:
                client, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._sem.acquire(blocking=False):
                try:
                    client.close()
                except OSError:
                    pass
                continue
            try:
                threading.Thread(target=self._handle, args=(client,), daemon=True).start()
            except Exception:
                self._sem.release()
                try:
                    client.close()
                except OSError:
                    pass

    def _handle(self, client):
        upstream = None
        up_thread = None
        try:
            upstream = socket.create_connection((self.target_host, self.target_port), timeout=10.0)
            upstream.settimeout(None)
            client.settimeout(None)
            up_thread = threading.Thread(
                target=self._pipe_up_to_client, args=(upstream, client), daemon=True
            )
            up_thread.start()

            writer = chain_writers(self.cfgs, _SocketSink(upstream))
            # Peek first 5 bytes so an entire TLS ClientHello record is fed as one write.
            peek = b""
            while len(peek) < 5:
                chunk = client.recv(5 - len(peek))
                if not chunk:
                    break
                peek += chunk
            if len(peek) == 5 and peek[0] == 22:
                need = ((peek[3] << 8) | peek[4])
                rec = bytearray(peek)
                while len(rec) < 5 + need:
                    chunk = client.recv((5 + need) - len(rec))
                    if not chunk:
                        break
                    rec.extend(chunk)
                writer.write(bytes(rec))
            elif peek:
                writer.write(peek)

            while True:
                data = client.recv(32768)
                if not data:
                    break
                writer.write(data)
            try:
                upstream.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            up_thread.join(timeout=15.0)
        except OSError:
            pass
        finally:
            self._sem.release()
            for s in (client, upstream):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    @staticmethod
    def _pipe_up_to_client(upstream, client):
        try:
            while True:
                data = upstream.recv(32768)
                if not data:
                    break
                client.sendall(data)
            # Half-close write side only so buffered response bytes are not
            # wiped by a Windows RST while the client is still reading.
            try:
                client.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except OSError:
            try:
                client.close()
            except OSError:
                pass

    def close(self):
        self._stop = True
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
            self._srv = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.close()


def prepare_base(base, profile):
    """Copy base, apply profile, and start local FragProxy instances for finalmask entries."""
    nb = BaseConfig(outs=[copy.deepcopy(o) for o in base.outs], exit_tag=base.exit_tag)
    proxies = []

    def close_all():
        for p in proxies:
            p.close()

    try:
        entries = nb.entry_hops()
        apply_profile(entries, profile)
        for o in entries:
            ss = o.get("streamSettings")
            if not isinstance(ss, dict) or ss.get("finalmask") is None:
                continue
            fm_val = ss.pop("finalmask")
            cfgs = parse_finalmask(fm_val)
            if not cfgs:
                continue
            host, port = addr_port(o)
            if not host or not port:
                continue
            fp = FragProxy(host, port, cfgs).start()
            proxies.append(fp)
            set_addr(o, "127.0.0.1", fp.port)
        return nb, close_all
    except Exception:
        close_all()
        raise


def build_tunnel_outbounds(link, base_text="", anti_dpi=None):
    """
    Build runtime Xray outbounds (or extract direct proxy URL) for a single link/Clean IP.

    Returns (name, protocol, direct_proxy_url_or_None, outbounds_or_None, stop_frag_fn).
    Callers MUST invoke `stop_frag_fn()` when done with the tunnel.
    """
    tok = (link or "").strip()
    if not tok:
        raise CheckerError("Empty config link.")

    has_base = bool((base_text or "").strip())
    prof = anti_dpi if anti_dpi is not None else AntiDpiProfile(enabled=False)

    clean_ip = parse_clean_ip_token(tok) if has_base else None
    if clean_ip is not None:
        ip_s, port_i = clean_ip
        label = f"{ip_s}:{port_i}" if port_i else ip_s
        base_obj = parse_base(base_text)
        cand_base = BaseConfig(outs=[copy.deepcopy(o) for o in base_obj.outs], exit_tag=base_obj.exit_tag)
        for hop in cand_base.entry_hops():
            set_addr(hop, ip_s, port_i)
        cand_prof = copy.deepcopy(prof)
        cand_prof.clean_ip = ""
        nb, stop_frag = prepare_base(cand_base, cand_prof)
        return label, "clean-ip", None, chain_outbounds(nb, None), stop_frag

    name, out = parse_link(tok)
    label = name or tok[:32]
    proto = out.get("protocol", "unknown")
    if "_direct_proxy" in out:
        return label, proto, out["_direct_proxy"], None, (lambda: None)

    if not has_base:
        own_base = BaseConfig(outs=[dict(out, tag="base")], exit_tag="base")
        nb, stop_frag = prepare_base(own_base, prof)
        return label, proto, None, chain_outbounds(nb, None), stop_frag

    base_obj = parse_base(base_text)
    nb, stop_frag = prepare_base(base_obj, prof)
    return label, proto, None, chain_outbounds(nb, out), stop_frag


def build_managed_xray_config(outbounds, port, log_file=None):
    """Build an Xray JSON dict with a mixed (HTTP+SOCKS5) loopback inbound."""
    outs = [to_classic(copy.deepcopy(o)) for o in outbounds]
    if not any(o.get("tag") == "direct" for o in outs):
        outs.append({"tag": "direct", "protocol": "freedom"})
    if not any(o.get("tag") == "block" for o in outs):
        outs.append({"tag": "block", "protocol": "blackhole"})
    sniff = {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False}
    log_cfg = {"loglevel": "warning"} if log_file else {"loglevel": "none"}
    if log_file:
        log_cfg["error"] = log_file
    return {
        "log": log_cfg,
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": int(port),
                "protocol": "mixed",
                "sniffing": sniff,
                "settings": {"auth": "noauth", "udp": True, "allowTransparent": False},
            }
        ],
        "outbounds": outs,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "port": "443", "network": "udp", "outboundTag": "block"},
                {"type": "field", "outboundTag": "direct", "ip": PRIVATE_CIDRS},
            ],
        },
    }


def export_xray_json(link, base_text="", profile=None, flavor="std"):
    """Build standalone Xray JSON config (mixed inbounds on 10808/10809)."""
    _, free = parse_link(link)
    if "_direct_proxy" in free:
        raise CheckerError("Direct HTTP/SOCKS proxies do not need an Xray JSON config.")
    chained = bool((base_text or "").strip())
    if not chained:
        free["tag"] = "proxy"
        outs = [free]
    else:
        b = parse_base(base_text)
        outs = chain_outbounds(b, free)

    entries = [
        o for o in outs
        if not dialer_of(o) and (not chained or o.get("tag") != "proxy")
    ]
    if profile is not None:
        apply_profile(entries, profile)

    for o in outs:
        to_classic(o)
        o["mux"] = {"enabled": False, "concurrency": -1}
        ss = o.get("streamSettings")
        if isinstance(ss, dict) and flavor == "std":
            ss.pop("finalmask", None)

    outs.extend([
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole"},
    ])
    sniff = {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False}
    cfg = {
        "log": {"loglevel": "warning"},
        "dns": {
            "hosts": {
                "dns.google": ["8.8.8.8", "8.8.4.4"],
                "cloudflare-dns.com": ["104.16.249.249", "104.16.248.249"],
            },
            "servers": ["https://cloudflare-dns.com/dns-query"],
            "tag": "dns-module",
        },
        "inbounds": [
            {"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "mixed", "sniffing": sniff,
             "settings": {"auth": "noauth", "udp": True, "allowTransparent": False}},
            {"tag": "socks2", "port": 10809, "listen": "127.0.0.1", "protocol": "mixed", "sniffing": sniff,
             "settings": {"auth": "noauth", "udp": True, "allowTransparent": False}},
        ],
        "outbounds": outs,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "port": "443", "network": "udp", "outboundTag": "block"},
                {"type": "field", "outboundTag": "direct", "ip": PRIVATE_CIDRS},
                {"type": "field", "inboundTag": ["dns-module"], "outboundTag": "proxy"},
            ],
        },
    }
    return json.dumps(cfg, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Xray Binary Discovery, Installer & Runner
# ---------------------------------------------------------------------------

def _xray_exe_name():
    return "xray.exe" if sys.platform == "win32" else "xray"


def find_xray_binary(pdir=None):
    """Locate an installed xray (or v2ray) binary across macOS, Windows, and Linux."""
    override = (os.environ.get("AGY_XRAY_PATH") or "").strip()
    if override and os.path.isfile(override):
        return override

    exe = _xray_exe_name()
    pdir = _proxy_dir(pdir)
    candidates = [
        os.path.join(pdir, "bin", exe),
        os.path.join(_HERE, "bin", exe),
    ]
    for name in ("xray", "v2ray"):
        w = shutil.which(name)
        if w:
            candidates.append(w)

    if sys.platform == "darwin":
        candidates.extend([
            "/opt/homebrew/bin/xray",
            "/usr/local/bin/xray",
            "/Applications/V2rayU.app/Contents/Resources/v2ray-core/v2ray",
            "/Applications/v2rayN.app/Contents/Resources/bin/xray/xray",
            os.path.expanduser("~/Library/Application Support/v2rayN/bin/xray/xray"),
            os.path.expanduser("~/Library/Application Support/V2rayU/v2ray-core/v2ray"),
        ])
    elif sys.platform == "win32":
        for root_env in ("LOCALAPPDATA", "ProgramFiles", "USERPROFILE"):
            root = os.environ.get(root_env)
            if not root:
                continue
            candidates.extend([
                os.path.join(root, "v2rayN", "bin", "xray", "xray.exe"),
                os.path.join(root, "Programs", "v2rayN", "bin", "xray", "xray.exe"),
                os.path.join(root, "xray", "xray.exe"),
            ])
    else:
        candidates.extend([
            "/usr/bin/xray",
            "/usr/local/bin/xray",
            os.path.expanduser("~/.local/bin/xray"),
            os.path.expanduser("~/.local/share/v2rayN/bin/xray/xray"),
        ])

    for p in candidates:
        if p and os.path.isfile(p) and (sys.platform == "win32" or os.access(p, os.X_OK)):
            return p
    return None


def _xray_release_asset():
    mach = platform.machine().lower()
    if sys.platform == "darwin":
        return "Xray-macos-arm64-v8a.zip" if mach in ("arm64", "aarch64") else "Xray-macos-64.zip"
    if sys.platform == "win32":
        if mach in ("arm64", "aarch64"):
            return "Xray-windows-arm64-v8a.zip"
        arch_w64 = (os.environ.get("PROCESSOR_ARCHITEW6432") or "").lower()
        is_64 = mach in ("amd64", "x86_64", "x64") or arch_w64 in ("amd64", "arm64") or struct.calcsize("P") == 8
        return "Xray-windows-64.zip" if is_64 else "Xray-windows-32.zip"
    if mach in ("arm64", "aarch64"):
        return "Xray-linux-arm64-v8a.zip"
    if mach in ("armv7l", "armv7"):
        return "Xray-linux-arm32-v7a.zip"
    return "Xray-linux-64.zip"


def _detect_system_proxy_url(pdir=None):
    """Return a reachable OS/env proxy URL that is not agy-proxy itself, or None."""
    own_ports = set(range(8899, 8910))
    pf = os.path.join(_proxy_dir(pdir), "proxy.port")
    if os.path.isfile(pf):
        try:
            raw_pf = open(pf, encoding="utf-8").read().strip()
            if raw_pf.isdigit():
                own_ports.add(int(raw_pf))
        except OSError:
            pass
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


def install_xray(pdir=None, proxy_url=None, timeout=120.0):
    """Download the official XTLS/Xray-core binary into <pdir>/bin/xray(.exe)."""
    pdir = _proxy_dir(pdir)
    bin_dir = os.path.join(pdir, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    asset = _xray_release_asset()
    url = f"https://github.com/XTLS/Xray-core/releases/latest/download/{asset}"

    def _download_with(px):
        # IMPORTANT: max_bytes=None. The release archive is ~15-20 MB, so the
        # default 2 MiB probe cap would truncate it and make zipfile fail with
        # "File is not a zip file".
        st, final_u, hdrs, data, _ = proxy_http_request(
            px, "GET", url, timeout=timeout, max_redirects=8, max_bytes=None
        )
        if st != 200 or not data:
            raise CheckerError(f"Failed to download {asset} (HTTP {st})")
        if not data.startswith(b"PK"):
            # GitHub blocked / captive portal / proxy login page returned 200 HTML.
            ctype = (hdrs or {}).get("content-type", "unknown")
            preview = data[:160].decode("utf-8", "replace").strip().replace("\n", " ")
            raise CheckerError(
                f"Downloaded {asset} is not a ZIP archive (HTTP {st}, "
                f"Content-Type: {ctype}). GitHub may be blocked or a proxy/login "
                f"page was returned; retry with a working proxy. "
                f"Response starts with: {preview!r}"
            )
        return final_u, data

    used_proxy = proxy_url
    try:
        final_url, body = _download_with(proxy_url)
    except Exception as first_exc:
        if proxy_url is None:
            sys_px = _detect_system_proxy_url(pdir)
            if sys_px:
                try:
                    used_proxy = sys_px
                    final_url, body = _download_with(sys_px)
                except CheckerError:
                    raise
                except Exception as exc2:
                    raise CheckerError(f"Failed to download {asset} via {sys_px}: {exc2}") from exc2
            elif isinstance(first_exc, CheckerError):
                raise
            else:
                raise CheckerError(f"Failed to download {asset}: {first_exc}") from first_exc
        elif isinstance(first_exc, CheckerError):
            raise
        else:
            raise CheckerError(f"Failed to download {asset}: {first_exc}") from first_exc

    dgst_url = f"{url}.dgst"
    try:
        st_d, _, _, dgst_body, _ = proxy_http_request(
            used_proxy,
            "GET",
            dgst_url,
            timeout=min(timeout, 20.0),
            max_redirects=8,
            max_bytes=65536,
        )
        if st_d == 200 and dgst_body:
            dgst_text = dgst_body.decode("utf-8", "replace")
            m = re.search(r"SHA2-256\s*=\s*([0-9a-fA-F]{64})", dgst_text)
            if m:
                import hashlib
                actual_sha = hashlib.sha256(body).hexdigest().lower()
                expected_sha = m.group(1).lower()
                if actual_sha != expected_sha:
                    raise CheckerError(
                        f"SHA-256 mismatch for {asset} (expected {expected_sha[:12]}, got {actual_sha[:12]})."
                    )
    except CheckerError:
        raise
    except Exception:
        log_kit_event("WARN", "install-xray", f"Could not verify .dgst checksum for {asset}", pdir=pdir)

    exe = _xray_exe_name()
    dest = os.path.join(bin_dir, exe)
    tmp = os.path.join(bin_dir, f".{exe}.{os.getpid()}.tmp")
    found = False
    try:
        try:
            zf_ctx = zipfile.ZipFile(io.BytesIO(body))
        except zipfile.BadZipFile as exc:
            raise CheckerError(
                f"Downloaded {asset} is corrupted or incomplete "
                f"({len(body)} bytes from {final_url}): {exc}"
            ) from exc
        with zf_ctx as zf:
            for member in zf.namelist():
                if os.path.basename(member) == exe and not member.endswith("/"):
                    with zf.open(member) as src, open(tmp, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    found = True
                    break
        if not found:
            raise CheckerError(f"{exe} not found inside {asset}")
        if sys.platform != "win32":
            os.chmod(tmp, 0o755)
        try:
            os.replace(tmp, dest)
        except PermissionError as exc:
            raise CheckerError(
                f"Cannot overwrite {dest} because {exe} is currently running or locked. "
                "Close any running xray process and retry."
            ) from exc
        return dest
    finally:
        if os.path.isfile(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


class XrayInstance:
    """Context manager running an isolated xray SOCKS5 inbound on 127.0.0.1."""

    def __init__(self, xray_bin, outbounds, startup_timeout=4.0):
        self.xray_bin = xray_bin
        self.outbounds = outbounds
        self.startup_timeout = startup_timeout
        self.port = 0
        self.proc = None
        self._cfg_path = None
        self._err_path = None

    @property
    def socks_url(self):
        return f"socks5h://127.0.0.1:{self.port}"

    def __enter__(self):
        outs = [to_classic(copy.deepcopy(o)) for o in self.outbounds]
        last_err = None
        for attempt in range(3):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                self.port = s.getsockname()[1]

            cfg = {
                "log": {"loglevel": "none"},
                "inbounds": [{
                    "tag": "in",
                    "listen": "127.0.0.1",
                    "port": self.port,
                    "protocol": "socks",
                    "settings": {"auth": "noauth"},
                }],
                "outbounds": outs,
            }
            fd, self._cfg_path = tempfile.mkstemp(prefix="agy_xray_", suffix=".json")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise

            err_fd, self._err_path = tempfile.mkstemp(prefix="agy_xray_err_", suffix=".log")
            err_fh = os.fdopen(err_fd, "wb")
            try:
                self.proc = subprocess.Popen(
                    [self.xray_bin, "run", "-c", self._cfg_path],
                    env=clean_proxy_env(),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=err_fh,
                    **_subprocess_flags(),
                )
            finally:
                err_fh.close()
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
                    self._cleanup()
                    if attempt < 2 and (
                        "address already in use" in low_err
                        or "only one usage of each socket address" in low_err
                        or "bind" in low_err
                    ):
                        last_err = err_txt or f"xray exited with code {rc}"
                        bind_conflict = True
                        break
                    raise CheckerError(err_txt or f"xray exited with code {rc}")
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                        return self
                except OSError:
                    time.sleep(0.05)
            if bind_conflict:
                continue
            self._cleanup()
            raise CheckerError(last_err or "xray failed to listen on local SOCKS port in time")

        self._cleanup()
        raise CheckerError(last_err or "xray failed to bind local SOCKS port")

    def _cleanup(self):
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
            self.proc = None
        for attr in ("_cfg_path", "_err_path"):
            p = getattr(self, attr, None)
            if p and os.path.isfile(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
            setattr(self, attr, None)

    def __exit__(self, *args):
        self._cleanup()


# ---------------------------------------------------------------------------
# Multi-Stage Health, Antigravity, Gemini API & Geo-IP Probes
# ---------------------------------------------------------------------------

def _shorten(text, limit=120):
    s = " ".join((text or "").split())
    return s if len(s) <= limit else s[:limit] + "…"


def probe_reach(proxy_url=None, timeout=10.0):
    """
    Fast connectivity & IP-rejection probe against Google Gemini API.
    Returns (status: 'ok'|'blocked'|'error', ms, err_msg).
    """
    try:
        code, _, _, _, ms = proxy_http_request(proxy_url, "GET", REACH_URL, timeout=timeout)
    except Exception as exc:
        return "error", 0, _shorten(str(exc))
    if code == 400:
        return "ok", ms, ""
    if code == 403:
        return "blocked", ms, "generativelanguage: HTTP 403"
    return "error", ms, f"generativelanguage: HTTP {code}"


def probe_antigravity(proxy_url=None, timeout=10.0):
    """
    Probe all 4 Antigravity Cloud Code & auto-updater endpoints concurrently.
    Returns (status: 'ok'|'blocked'|'error', err_msg).
    """
    def _one(p):
        hdrs = {"Content-Type": "application/json"} if p["body"] is not None else None
        try:
            code, _, _, _, _ = proxy_http_request(
                proxy_url, p["method"], p["url"], body=p["body"], headers=hdrs, timeout=timeout
            )
            return p["name"], code, p["want"], None
        except Exception as exc:
            return p["name"], 0, p["want"], _shorten(str(exc))

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(ANTIGRAVITY_PROBES)) as ex:
        outcomes = list(ex.map(_one, ANTIGRAVITY_PROBES))

    first_err = ""
    for name, code, want, err in outcomes:
        if err is None and code == 403:
            return "blocked", f"{name}: HTTP 403"
        if not first_err:
            if err is not None:
                first_err = f"{name}: {err}"
            elif code != want:
                first_err = f"{name}: HTTP {code}"
    if first_err:
        return "error", first_err
    return "ok", ""


def probe_geo(proxy_url=None, timeout=6.0):
    """
    Query exit IP, IPv4, country, city, ISP, and datacenter/IPv6 flags through proxy_url.
    """
    per_req = min(float(timeout), 3.0)
    geo = {}
    geo_err = ""
    for url in ("https://ipwho.is/", "https://ipinfo.io/json"):
        try:
            code, _, _, body, _ = proxy_http_request(proxy_url, "GET", url, timeout=per_req)
            if code != 200:
                geo_err = f"HTTP {code}"
                continue
            data = json.loads(body.decode("utf-8", "replace"))
            if isinstance(data, dict) and data.get("ip"):
                cc = (data.get("country_code") or data.get("country") or "").upper()
                country = data.get("country") if data.get("country_code") else cc
                conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
                isp = conn.get("isp") or conn.get("org") or data.get("org") or "-"
                geo = {
                    "ip": str(data.get("ip") or "-"),
                    "country_code": cc or "-",
                    "country": str(country or "-"),
                    "city": str(data.get("city") or "-"),
                    "isp": str(isp),
                }
                geo_err = ""
                break
        except Exception as exc:
            geo_err = _shorten(str(exc))

    if not geo:
        # Lightweight fallback via Cloudflare trace
        try:
            code, _, _, body, _ = proxy_http_request(
                proxy_url, "GET", "https://www.cloudflare.com/cdn-cgi/trace", timeout=per_req
            )
            if code == 200:
                kv = {}
                for line in body.decode("utf-8", "replace").splitlines():
                    k, _, v = line.partition("=")
                    if k and v:
                        kv[k.strip()] = v.strip()
                if kv.get("ip"):
                    geo = {
                        "ip": kv["ip"],
                        "country_code": kv.get("loc", "-").upper(),
                        "country": kv.get("loc", "-").upper(),
                        "city": kv.get("colo", "-"),
                        "isp": "-",
                    }
                    geo_err = ""
        except Exception as exc:
            if not geo_err:
                geo_err = _shorten(str(exc))

    ipv4 = ""
    try:
        code, _, _, body, _ = proxy_http_request(
            proxy_url, "GET", "https://api4.ipify.org?format=json", timeout=min(per_req, 2.5)
        )
        if code == 200:
            v4 = json.loads(body.decode("utf-8", "replace"))
            if isinstance(v4, dict) and v4.get("ip"):
                ipv4 = str(v4["ip"])
    except Exception:
        pass

    ip_val = geo.get("ip", "")
    cc = geo.get("country_code", "")
    isp_low = (geo.get("isp") or "").lower()
    is_dc = any(h in isp_low for h in DATACENTER_HINTS)
    is_v6 = ":" in ip_val
    is_restricted = cc in UNSUPPORTED_COUNTRIES

    return {
        "geo": geo,
        "ipv4": ipv4,
        "geo_error": geo_err,
        "is_datacenter": is_dc,
        "is_ipv6": is_v6,
        "is_restricted": is_restricted,
    }


def check_connection(
    proxy_url=None,
    need="antigravity",
    timeout=10.0,
    check_geo=True,
    browser_session=None,
    browser_cookies=None,
    stop_event=None,
):
    """
    Run multi-stage checks through `proxy_url` (or direct when None).
    Returns a ConfigResult.
    """
    res = ConfigResult(index=0, name="connection", link=proxy_url or "direct", protocol="proxy" if proxy_url else "direct", status="error")

    r_status, ms, r_err = probe_reach(proxy_url, timeout=timeout)
    res.ms = ms
    if r_status != "ok":
        res.status = r_status
        res.err = r_err
        return res

    need_low = (need or "antigravity").lower()
    if need_low in ("all", "antigravity"):
        ag_st, ag_err = probe_antigravity(proxy_url, timeout=timeout)
        res.antigravity = ag_st
        if ag_st != "ok":
            res.status = ag_st
            res.err = ag_err
            if check_geo:
                _attach_geo(res, proxy_url, timeout)
            return res

    if check_geo:
        _attach_geo(res, proxy_url, timeout)

    if browser_session is not None and browser_cookies is not None and need_low != "antigravity":
        import agy_browser_region
        if not proxy_url:
            raise CheckerError("Browser region check requires a local SOCKS5/HTTP proxy endpoint.")
        reg = browser_session.check_region(proxy_url, browser_cookies, stop_event=stop_event)
        res.studio = reg["studio"]
        res.gemini = reg["gemini"]
        if reg["studio"] == "signin" or reg["gemini"] == "signin":
            res.status = "error"
            res.err = "Google browser session expired; run browser-login again."
            return res
        res.status = agy_browser_region.verdict_of(
            need_low,
            studio=res.studio,
            gemini=res.gemini,
            antigravity=res.antigravity or "ok",
        )
        return res

    if need_low in ("all", "antigravity"):
        res.status = "ok" if res.antigravity == "ok" else "reachable"
    else:
        res.status = "reachable"
    return res


def _attach_geo(res, proxy_url, timeout):
    ginfo = probe_geo(proxy_url, timeout=min(timeout, 6.0))
    geo = ginfo.get("geo") or {}
    res.ip = geo.get("ip", "")
    res.ipv4 = ginfo.get("ipv4", "")
    res.country_code = geo.get("country_code", "")
    res.country = geo.get("country", "")
    res.city = geo.get("city", "")
    res.isp = geo.get("isp", "")
    res.is_datacenter = ginfo.get("is_datacenter", False)
    res.is_ipv6 = ginfo.get("is_ipv6", False)


# ---------------------------------------------------------------------------
# Batch Scanner & Exporter
# ---------------------------------------------------------------------------

def source_urls(source, custom=""):
    s = (source or "").strip().lower()
    if s == "custom":
        if not (custom or "").startswith(("http://", "https://")):
            raise CheckerError("Custom subscription URL must start with http:// or https://")
        return [custom.strip()]
    if s not in FREE_SOURCES:
        raise CheckerError(f"Unknown preset source {source!r}; choose from {', '.join(FREE_SOURCES)}")
    if s == "top100":
        return [
            f"https://raw.githubusercontent.com/{FREE_CONFIG_REPO}/main/top100.txt",
            f"https://cdn.jsdelivr.net/gh/{FREE_CONFIG_REPO}@main/top100.txt",
        ]
    return [
        f"https://raw.githubusercontent.com/{FREE_CONFIG_REPO}/main/{s}/configs.txt",
        f"https://cdn.jsdelivr.net/gh/{FREE_CONFIG_REPO}@main/{s}/configs.txt",
        f"https://raw.githubusercontent.com/{FREE_CONFIG_REPO}/main/{s}/configs_base64.txt",
    ]


def fetch_subscription(urls, proxy_url=None, base_text="", timeout=20.0):
    """Fetch config list from URLs directly, then optionally through proxy_url or base_text."""
    if isinstance(urls, str):
        urls = [urls]
    last_err = ""
    for p in ([None] + ([proxy_url] if proxy_url else [])):
        for u in urls:
            try:
                code, _, _, body, _ = proxy_http_request(p, "GET", u, timeout=timeout)
                if code == 200 and body:
                    return body.decode("utf-8", "replace")
                last_err = f"HTTP {code}"
            except Exception as exc:
                last_err = _shorten(str(exc))

    if (base_text or "").strip():
        xray_bin = find_xray_binary()
        if xray_bin:
            base = parse_base(base_text)
            nb, stop_frag = prepare_base(base, AntiDpiProfile(enabled=False))
            try:
                with XrayInstance(xray_bin, chain_outbounds(nb, None)) as inst:
                    for u in urls:
                        try:
                            code, _, _, body, _ = proxy_http_request(inst.socks_url, "GET", u, timeout=timeout)
                            if code == 200 and body:
                                return body.decode("utf-8", "replace")
                        except Exception as exc:
                            last_err = _shorten(str(exc))
            finally:
                stop_frag()

    raise CheckerError(f"Could not download config list ({last_err or 'network error'}).")


def load_input_text(input_spec="", source="", custom="", proxy_url=None, base_text=""):
    """Load raw config list text from a file path, URL, pasted text, or preset source."""
    spec = (input_spec or "").strip()
    if spec == "-":
        return sys.stdin.read()
    spec_path = spec.strip('"').strip("'")
    if spec_path and "\n" not in spec_path and os.path.isfile(os.path.expanduser(spec_path)):
        with open(os.path.expanduser(spec_path), encoding="utf-8", errors="replace") as f:
            return f.read()
    if spec.startswith(("http://", "https://")) and "\n" not in spec and " " not in spec:
        return fetch_subscription([spec], proxy_url=proxy_url, base_text=base_text)
    if spec:
        return spec
    if source:
        urls = source_urls(source, custom=custom)
        return fetch_subscription(urls, proxy_url=proxy_url, base_text=base_text)
    raise CheckerError("No configs, file, URL, or preset source provided.")


def scan_configs(
    raw_text,
    *,
    base_text="",
    need="antigravity",
    mode="fast",
    anti_dpi=None,
    limit=0,
    concurrency=12,
    browser_concurrency=3,
    timeout=10.0,
    shuffle=False,
    check_geo=True,
    pdir=None,
    progress_cb=None,
    stop_event=None,
):
    """
    Test a list of V2Ray configs, HTTP/SOCKS proxies, or Clean IPs (when base_text is set).

    Returns list of ConfigResult sorted with healthy configs first by lowest ping.
    """
    pdir = _proxy_dir(pdir)
    need_low = (need or "antigravity").lower()
    mode_low = (mode or "fast").lower()
    use_browser = (mode_low == "browser" and need_low != "antigravity")

    has_base = bool((base_text or "").strip())
    links = extract_links(raw_text, shuffle=shuffle, allow_bare_ips=has_base)
    if limit and limit > 0:
        links = links[:limit]
    if not links:
        raise CheckerError("No valid vless/vmess/trojan/ss/proxy links found.")

    parsed_items = []
    needs_xray = False
    for idx, tok in enumerate(links):
        clean_ip = parse_clean_ip_token(tok) if has_base else None
        if clean_ip is not None:
            ip_s, port_i = clean_ip
            label = f"{ip_s}:{port_i}" if port_i else ip_s
            parsed_items.append((idx, label, tok, "clean-ip", {"_clean_ip": (ip_s, port_i)}))
            needs_xray = True
            continue
        try:
            name, out = parse_link(tok)
        except Exception as exc:
            parsed_items.append((idx, tok[:32], tok, "invalid", {"_parse_error": str(exc)}))
            continue
        if "_direct_proxy" in out:
            parsed_items.append((idx, name or tok[:32], tok, out["protocol"], out))
        else:
            parsed_items.append((idx, name or tok[:32], tok, out["protocol"], out))
            needs_xray = True

    xray_bin = None
    if needs_xray:
        xray_bin = find_xray_binary(pdir)
        if not xray_bin:
            raise CheckerError(
                "xray binary not found (needed for vless/vmess/trojan/ss configs). "
                "Install xray or run `agy-panel install-xray`."
            )

    base_obj = None
    prepared_base = None
    stop_base_frag = lambda: None
    if has_base:
        base_obj = parse_base(base_text)
        prepared_base, stop_base_frag = prepare_base(base_obj, anti_dpi or AntiDpiProfile(enabled=False))

    browser_sess = None
    browser_cookies = None
    if use_browser:
        import agy_browser_region
        browser_cookies = agy_browser_region.restore_browser_cookies(pdir)
        browser_sess = agy_browser_region.BrowserSession(headless=True, url="about:blank", pdir=pdir).start()

    browser_sem = threading.Semaphore(max(1, int(browser_concurrency)))
    progress_lock = threading.Lock()
    done_count = 0
    total = len(parsed_items)
    signed_out_flag = threading.Event()
    local_stop = stop_event or threading.Event()

    def _run_one(entry):
        nonlocal done_count
        idx, name, tok, proto, obj = entry

        if "_parse_error" in obj:
            res = ConfigResult(index=idx, name=name, link=tok, protocol=proto, status="error", err=obj["_parse_error"])
            _report(res)
            return res

        if local_stop.is_set():
            res = ConfigResult(index=idx, name=name, link=tok, protocol=proto, status="error", err="canceled")
            _report(res)
            return res

        # Direct HTTP/SOCKS proxy URL (no xray needed)
        if "_direct_proxy" in obj:
            res = _check_through_proxy(
                idx, name, tok, proto, obj["_direct_proxy"],
                need=need_low, timeout=timeout, check_geo=check_geo,
                browser_sess=browser_sess if use_browser else None,
                browser_cookies=browser_cookies,
                browser_sem=browser_sem,
                stop_event=local_stop,
                signed_out_flag=signed_out_flag,
            )
            _report(res)
            return res

        # Clean-IP mode: clone base_obj and point entry hop(s) at candidate IP
        stop_own = lambda: None
        try:
            if "_clean_ip" in obj:
                ip_s, port_i = obj["_clean_ip"]
                cand_base = BaseConfig(outs=[copy.deepcopy(o) for o in base_obj.outs], exit_tag=base_obj.exit_tag)
                for hop in cand_base.entry_hops():
                    set_addr(hop, ip_s, port_i)
                cand_prof = copy.deepcopy(anti_dpi) if anti_dpi else AntiDpiProfile(enabled=False)
                cand_prof.clean_ip = ""
                nb, stop_own = prepare_base(cand_base, cand_prof)
                outs = chain_outbounds(nb, None)
            elif not has_base:
                own_base = BaseConfig(outs=[dict(obj, tag="base")], exit_tag="base")
                nb, stop_own = prepare_base(own_base, anti_dpi or AntiDpiProfile(enabled=False))
                outs = chain_outbounds(nb, None)
            else:
                outs = chain_outbounds(prepared_base, obj)

            with XrayInstance(xray_bin, outs) as inst:
                res = _check_through_proxy(
                    idx, name, tok, proto, inst.socks_url,
                    need=need_low, timeout=timeout, check_geo=check_geo,
                    browser_sess=browser_sess if use_browser else None,
                    browser_cookies=browser_cookies,
                    browser_sem=browser_sem,
                    stop_event=local_stop,
                    signed_out_flag=signed_out_flag,
                )
        except Exception as exc:
            res = ConfigResult(index=idx, name=name, link=tok, protocol=proto, status="error", err=_shorten(str(exc)))
        finally:
            stop_own()

        _report(res)
        return res

    def _report(res):
        nonlocal done_count
        with progress_lock:
            done_count += 1
            cur = done_count
        if progress_cb is not None:
            progress_cb(cur, total, res)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(concurrency))) as pool:
            results = list(pool.map(_run_one, parsed_items))
    finally:
        stop_base_frag()
        if browser_sess is not None:
            browser_sess.close()

    if signed_out_flag.is_set():
        raise CheckerError("Google browser session expired during scan; run browser-login again.")

    # Sort healthy configs first, lowest latency first, preferring non-datacenter IPv4
    status_rank = {"ok": 0, "reachable": 1, "blocked": 2, "error": 3}
    results.sort(key=lambda r: (
        status_rank.get(r.status, 9),
        1 if r.is_datacenter else 0,
        1 if r.is_ipv6 else 0,
        r.ms if r.ms > 0 else 999999,
        r.index,
    ))
    return results


def _check_through_proxy(
    idx, name, tok, proto, proxy_url,
    *, need, timeout, check_geo, browser_sess, browser_cookies, browser_sem, stop_event, signed_out_flag,
):
    res = ConfigResult(index=idx, name=name, link=tok, protocol=proto, status="error")

    r_status, ms, r_err = probe_reach(proxy_url, timeout=timeout)
    res.ms = ms
    if r_status != "ok":
        res.status = r_status
        res.err = r_err
        return res

    if need in ("all", "antigravity"):
        ag_st, ag_err = probe_antigravity(proxy_url, timeout=timeout)
        res.antigravity = ag_st
        if ag_st != "ok":
            res.status = ag_st
            res.err = ag_err
            if check_geo:
                _attach_geo(res, proxy_url, timeout)
            return res

    if check_geo:
        _attach_geo(res, proxy_url, timeout)

    if browser_sess is not None and browser_cookies is not None and need != "antigravity":
        import agy_browser_region
        if stop_event.is_set():
            res.err = "canceled"
            return res
        browser_sem.acquire()
        try:
            if stop_event.is_set():
                res.err = "canceled"
                return res
            reg = browser_sess.check_region(proxy_url, browser_cookies, stop_event=stop_event)
        except Exception as exc:
            res.status = "error"
            res.err = _shorten(str(exc))
            return res
        finally:
            browser_sem.release()

        res.studio = reg["studio"]
        res.gemini = reg["gemini"]
        if res.studio == "signin" or res.gemini == "signin":
            signed_out_flag.set()
            stop_event.set()
            res.status = "error"
            res.err = "Google session expired"
            return res

        res.status = agy_browser_region.verdict_of(
            need, studio=res.studio, gemini=res.gemini, antigravity=res.antigravity or "ok"
        )
        return res

    res.status = "ok" if (need in ("all", "antigravity") and res.antigravity == "ok") else "reachable"
    return res


def export_results(results, fmt="links", base_text="", profile=None, flavor="std", only_ok=True):
    """Export scan results as 'links', 'base64', 'json', or 'xray'."""
    items = [r for r in results if r.status in ("ok", "reachable")] if only_ok else list(results)
    fmt = (fmt or "links").lower()
    if fmt == "links":
        return "\n".join(r.link for r in items) + ("\n" if items else "")
    if fmt == "base64":
        raw = "\n".join(r.link for r in items).encode("utf-8")
        return base64.b64encode(raw).decode("ascii") + "\n"
    if fmt == "json":
        return json.dumps([r.to_dict() for r in items], indent=2, ensure_ascii=False) + "\n"
    if fmt == "xray":
        for r in items:
            if not is_direct_proxy_url(r.link) and not parse_clean_ip_token(r.link):
                return export_xray_json(r.link, base_text=base_text, profile=profile, flavor=flavor) + "\n"
        raise CheckerError("No V2Ray share link available to export as Xray JSON.")
    raise CheckerError(f"Unknown export format: {fmt!r}")
