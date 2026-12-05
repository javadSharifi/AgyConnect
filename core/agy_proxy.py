#!/usr/bin/env python3
"""
agy-eligibility-proxy: local HTTPS MITM proxy that makes the Google Antigravity
CLI (`agy`) work from unsupported locations.

Only `/v1internal:loadCodeAssist` on `daily-cloudcode-pa.googleapis.com` is
buffered and stripped of `ineligibleTiers`. Everything else on that host is
streamed bidirectionally with HTTP/1.1 framing preserved, and all other hosts
are passed through as raw TLS/TCP tunnels without decryption.
"""
import argparse
import atexit
import base64
import datetime
import gzip
import http.client
import ipaddress
import json
import os
import re
import selectors
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import zlib

BASE = os.environ.get("AGY_PROXY_DIR") or os.path.expanduser("~/.config/agy-proxy")
CA_DIR = os.path.join(BASE, "ca")
LEAF_DIR = os.path.join(BASE, "leaves")
LOG = os.path.join(BASE, "proxy.log")
PORT_FILE = os.path.join(BASE, "proxy.port")
PID_FILE = os.path.join(BASE, "proxy.pid")
TOKEN_FILE = os.path.join(BASE, "proxy.token")
_CONTROL_TOKEN = ""
CA_CERT = os.path.join(CA_DIR, "ca.pem")
CA_KEY = os.path.join(CA_DIR, "ca.key")
CA_BUNDLE = os.path.join(CA_DIR, "ca-bundle.pem")

TARGET_HOST = "daily-cloudcode-pa.googleapis.com"
REWRITE_PATH = b"/v1internal:loadCodeAssist"
INTERCEPT_HOSTS = {
    TARGET_HOST,
    "cloudcode-pa.googleapis.com",
    "autopush-cloudcode-pa.googleapis.com",
}
INTERCEPT_PORTS = {443}

# Layered timeouts (seconds).
CONNECT_TIMEOUT = 8.0
UPSTREAM_PROXY_CONNECT_TIMEOUT = 14.0
TLS_HANDSHAKE_TIMEOUT = 15.0
CLIENT_IDLE_TIMEOUT = 60.0
UPSTREAM_IDLE_TIMEOUT = 180.0
PASSTHROUGH_IDLE_TIMEOUT = 300.0

UPSTREAM_CONNECT_ATTEMPTS = 3
UPSTREAM_CONNECT_BACKOFF = (0.5, 1.0)

MAX_HEADER_BYTES = 1 * 1024 * 1024
MAX_CONNECT_HEADER_BYTES = 64 * 1024
MAX_REWRITE_BODY = 10 * 1024 * 1024
MAX_LOG_BYTES = 5 * 1024 * 1024
LEAF_CACHE_TTL = 12 * 3600
PIPE_BUF_CAP = 256 * 1024
CHUNK = 65536
MAX_CONCURRENT_CONNS = 256

REPEAT_WINDOW = 30.0
REPEAT_RUN = 50

LISTEN_PORT = 8899
FALLBACK_PORTS = tuple(range(8900, 8910))
UPSTREAM_PROXY = None
_UPSTREAM_LOCK = threading.Lock()
VPN_SUPERVISOR = None


def _get_runtime_upstream():
    """Return the active UPSTREAM_PROXY under lock."""
    with _UPSTREAM_LOCK:
        return UPSTREAM_PROXY

ALLOWED_METHODS = {
    b"GET", b"POST", b"PUT", b"DELETE", b"PATCH", b"HEAD", b"OPTIONS",
}

RESP_ESTABLISHED = b"HTTP/1.1 200 Connection Established\r\n\r\n"
RESP_BAD_REQUEST = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
RESP_NOT_ALLOWED = b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
RESP_TOO_LARGE = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
RESP_BAD_GATEWAY = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
RESP_HEALTH = b"HTTP/1.1 200 OK\r\nX-Agy-Proxy: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"

LOCK = threading.RLock()
LOG_LOCK = threading.Lock()
LEAF_CTX_CACHE = {}
CONN_SEM = threading.BoundedSemaphore(MAX_CONCURRENT_CONNS)
_REPEAT_STATE = None


_CHUNK_HEX_RE = re.compile(rb"^[0-9A-Fa-f]+$")


class UpstreamProxy:
    """Parsed upstream HTTP/HTTPS CONNECT or SOCKS5 proxy configuration."""

    def __init__(self, host, port, auth=None, scheme="http"):
        self.host = host
        self.port = port
        self.auth = auth
        self.scheme = scheme.lower()

    def display(self):
        if self.auth:
            user = self.auth.split(":", 1)[0]
            return f"{self.scheme}://{user}:***@{self.host}:{self.port}"
        return f"{self.scheme}://{self.host}:{self.port}"


def parse_upstream(raw):
    """Parse `[http[s]|socks5[h]://][user:pass@]host[:port][/...]` into UpstreamProxy."""
    s = (raw or "").strip()
    if not s:
        raise ValueError("empty upstream proxy")
    has_scheme = "://" in s
    target_url = s if has_scheme else f"http://{s}"
    parsed = urllib.parse.urlsplit(target_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https", "socks5", "socks5h"):
        raise ValueError(f"unsupported upstream proxy scheme: {scheme}")
    if not parsed.hostname:
        raise ValueError(f"missing host in upstream proxy: {raw!r}")
    host = parsed.hostname.rstrip(".").lower()
    if any(c.isspace() for c in host):
        raise ValueError(f"invalid host in upstream proxy: {raw!r}")
    port = parsed.port
    if port is None:
        if scheme == "https":
            port = 443
        elif scheme in ("socks5", "socks5h"):
            port = 1080
        else:
            port = 80
    if not (1 <= port <= 65535):
        raise ValueError(f"invalid port in upstream proxy: {port}")
    auth = None
    if parsed.username is not None:
        if parsed.password is None:
            raise ValueError("upstream proxy auth must be user:pass")
        user = urllib.parse.unquote(parsed.username)
        pw = urllib.parse.unquote(parsed.password)
        auth = f"{user}:{pw}"
    return UpstreamProxy(host, port, auth, scheme=scheme)


def validate_upstream_not_self(up, listen_port):
    """Raise ValueError if `up` points back to this proxy's own loopback port."""
    if up is not None and _is_loopback_target(up.host) and up.port == listen_port:
        raise ValueError(f"upstream proxy cannot point to self ({up.host}:{listen_port})")


def _subprocess_flags():
    """Return platform-specific subprocess kwargs (suppress console window on Windows)."""
    if sys.platform == "win32" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def _find_openssl():
    """Locate the openssl executable across macOS, Linux, and Windows."""
    found = shutil.which("openssl")
    if found:
        return found
    if sys.platform == "win32":
        here_dir = os.path.dirname(os.path.abspath(__file__))
        win_candidates = [
            os.path.join(here_dir, "openssl", "openssl.exe"),
            os.path.join(BASE, "openssl", "openssl.exe"),
        ]
        for env_var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "SystemDrive"):
            root = os.environ.get(env_var)
            if not root:
                continue
            if env_var == "SystemDrive" and not root.endswith("\\"):
                root = root + "\\"
            win_candidates.extend([
                os.path.join(root, "Git", "usr", "bin", "openssl.exe"),
                os.path.join(root, "Git", "mingw64", "bin", "openssl.exe"),
                os.path.join(root, "OpenSSL-Win64", "bin", "openssl.exe"),
                os.path.join(root, "OpenSSL-Win32", "bin", "openssl.exe"),
                os.path.join(root, "Programs", "Git", "usr", "bin", "openssl.exe"),
                os.path.join(root, "Programs", "Git", "mingw64", "bin", "openssl.exe"),
                os.path.join(root, "Programs", "OpenSSL-Win64", "bin", "openssl.exe"),
                os.path.join(root, "FireDaemon OpenSSL 3", "bin", "openssl.exe"),
            ])
        for p in win_candidates:
            if os.path.isfile(p):
                return p
    return "openssl"


def _export_windows_root_cas():
    """Export Windows ROOT store CAs to a PEM file using stdlib ssl.enum_certificates."""
    if sys.platform != "win32" or not hasattr(ssl, "enum_certificates"):
        return None
    out_path = os.path.join(BASE, "windows-roots.pem")
    try:
        if os.path.isfile(out_path) and (time.time() - os.path.getmtime(out_path)) < 86400:
            if os.path.getsize(out_path) > 0:
                return out_path
    except OSError:
        pass
    pems = []
    try:
        for cert_bytes, encoding, _trust in ssl.enum_certificates("ROOT"):
            if encoding == "x509_asn":
                pems.append(ssl.DER_cert_to_PEM_cert(cert_bytes))
    except Exception:
        return None
    if not pems:
        return None
    os.makedirs(BASE, exist_ok=True)
    tmp = f"{out_path}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        with open(tmp, "w", encoding="ascii") as f:
            f.write("".join(pems))
        os.replace(tmp, out_path)
        return out_path
    except OSError:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
        return None


def _find_system_ca_file():
    """Locate the OS CA bundle without trusting our own ca.pem."""
    ca_dir_abs = os.path.abspath(CA_DIR)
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
        cpath = certifi.where()
        if cpath and os.path.isfile(cpath):
            return cpath
    except Exception:
        pass
    return _export_windows_root_cas()


def _build_upstream_ctx():
    """Create the TLS client context for upstream connections."""
    sys_ca = _find_system_ca_file()
    if sys_ca:
        ctx = ssl.create_default_context(cafile=sys_ca)
    else:
        ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


UPSTREAM_CTX = _build_upstream_ctx()


def ts():
    return datetime.datetime.now().strftime("%m-%d %H:%M:%S")


def _collapse_repeat(msg, now):
    global _REPEAT_STATE
    if _REPEAT_STATE is not None:
        prev, count, last_at = _REPEAT_STATE
        if prev == msg and (now - last_at) < REPEAT_WINDOW:
            count += 1
            _REPEAT_STATE = (prev, count, now)
            if count >= REPEAT_RUN:
                _REPEAT_STATE = (prev, 0, now)
                return f"↑ repeated {count} times", False
            return None, False
        held = count
        _REPEAT_STATE = (msg, 0, now)
        tally = f"↑ repeated {held} times" if held > 0 else None
        return tally, True
    _REPEAT_STATE = (msg, 0, now)
    return None, True


def log(msg):
    clean = msg.rstrip("\r\n")
    stamp = ts()
    now = time.monotonic()
    with LOG_LOCK:
        tally, write_msg = _collapse_repeat(clean, now)
        if tally is None and not write_msg:
            return
        lines = []
        if tally is not None:
            lines.append(f"[{stamp}] {tally}\n")
        if write_msg:
            lines.append(f"[{stamp}] {clean}\n")
        payload = "".join(lines)
        try:
            os.makedirs(BASE, exist_ok=True)
            if os.path.exists(LOG) and os.path.getsize(LOG) >= MAX_LOG_BYTES:
                os.replace(LOG, f"{LOG}.1")
            with open(LOG, "a", encoding="utf-8") as f:
                f.write(payload)
        except Exception:
            pass


def _write_ca_bundle():
    """Build ca-bundle.pem = system root CAs + our local ca.pem atomically."""
    if not os.path.exists(CA_CERT):
        return
    with open(CA_CERT, "rb") as f:
        local_ca = f.read()
    sys_ca_path = _find_system_ca_file()
    sys_ca = b""
    if sys_ca_path:
        try:
            with open(sys_ca_path, "rb") as f:
                sys_ca = f.read()
        except OSError:
            sys_ca = b""
    combined = sys_ca
    if combined and not combined.endswith(b"\n"):
        combined += b"\n"
    combined += local_ca
    tmp = os.path.join(CA_DIR, f".ca-bundle.{uuid.uuid4().hex[:8]}.pem")
    try:
        with open(tmp, "wb") as f:
            f.write(combined)
        os.replace(tmp, CA_BUNDLE)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


_VALIDATED_CA_CERT = None


def _ca_cert_is_valid(openssl_bin, sp_flags):
    """Verify CA_CERT self-signs cleanly (catches older Windows CAs with duplicate BasicConstraints)."""
    global _VALIDATED_CA_CERT
    if _VALIDATED_CA_CERT == CA_CERT:
        return True
    try:
        res = subprocess.run(
            [openssl_bin, "verify", "-CAfile", CA_CERT, CA_CERT],
            capture_output=True,
            **sp_flags,
        )
    except OSError:
        return True
    if res.returncode == 0:
        _VALIDATED_CA_CERT = CA_CERT
        return True
    return False


def _ensure_ca_unlocked():
    global _VALIDATED_CA_CERT
    os.makedirs(CA_DIR, exist_ok=True)
    os.makedirs(LEAF_DIR, exist_ok=True)
    openssl_bin = _find_openssl()
    sp_flags = _subprocess_flags()
    need_gen = not (os.path.exists(CA_CERT) and os.path.exists(CA_KEY))
    if not need_gen and not _ca_cert_is_valid(openssl_bin, sp_flags):
        log("[ca] existing local CA failed self-verification; regenerating")
        need_gen = True
        LEAF_CTX_CACHE.clear()
        try:
            for fname in os.listdir(LEAF_DIR):
                try:
                    os.remove(os.path.join(LEAF_DIR, fname))
                except OSError:
                    pass
        except OSError:
            pass
    if need_gen:
        uid = uuid.uuid4().hex[:8]
        tmp_key = os.path.join(CA_DIR, f".ca.{uid}.key")
        tmp_crt = os.path.join(CA_DIR, f".ca.{uid}.pem")
        tmp_cfg = os.path.join(CA_DIR, f".ca.{uid}.cnf")
        ca_cfg = (
            "[req]\n"
            "distinguished_name=dn\n"
            "x509_extensions=v3_ca\n"
            "prompt=no\n"
            "[dn]\n"
            "CN=agy-proxy local CA\n"
            "[v3_ca]\n"
            "subjectKeyIdentifier=hash\n"
            "basicConstraints=critical,CA:TRUE\n"
            "keyUsage=critical,keyCertSign,cRLSign\n"
        )
        try:
            with open(tmp_cfg, "w", encoding="ascii") as f:
                f.write(ca_cfg)
            subprocess.run(
                [openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", tmp_key, "-out", tmp_crt, "-days", "3650",
                 "-config", tmp_cfg],
                check=True, capture_output=True, **sp_flags)
            os.chmod(tmp_key, 0o600)
            os.replace(tmp_key, CA_KEY)
            os.replace(tmp_crt, CA_CERT)
            _VALIDATED_CA_CERT = CA_CERT
        finally:
            for p in (tmp_key, tmp_crt, tmp_cfg):
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
    sys_ca_path = _find_system_ca_file()
    need_bundle = (
        need_gen
        or not os.path.exists(CA_BUNDLE)
        or (os.path.getmtime(CA_CERT) > os.path.getmtime(CA_BUNDLE))
        or (
            sys_ca_path is not None
            and os.path.exists(sys_ca_path)
            and os.path.getmtime(sys_ca_path) > os.path.getmtime(CA_BUNDLE)
        )
    )
    if need_bundle:
        _write_ca_bundle()


def ensure_ca():
    with LOCK:
        _ensure_ca_unlocked()


def _san_entry(host):
    """Return an OpenSSL subjectAltName entry after rejecting unsafe chars."""
    if not host or any(c in host for c in ("\r", "\n", ",", "\x00", "/")):
        raise ValueError(f"Unsafe host for certificate: {host!r}")
    try:
        ipaddress.ip_address(host)
        return f"IP:{host}"
    except ValueError:
        return f"DNS:{host}"


def gen_leaf(host):
    """Generate (or overwrite atomically) a 2-day leaf key/cert for `host`."""
    host = host.rstrip(".").lower()
    san = _san_entry(host)
    cn = host if len(host) <= 64 else "agy-proxy-leaf"
    cn_safe = re.sub(r"[^A-Za-z0-9._:-]", "_", cn)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", host)
    uid = uuid.uuid4().hex[:8]
    os.makedirs(LEAF_DIR, exist_ok=True)
    tmp_key = os.path.join(LEAF_DIR, f".{safe}.{uid}.key")
    tmp_csr = os.path.join(LEAF_DIR, f".{safe}.{uid}.csr")
    tmp_crt = os.path.join(LEAF_DIR, f".{safe}.{uid}.crt")
    tmp_ext = os.path.join(LEAF_DIR, f".{safe}.{uid}.ext")
    tmp_cfg = os.path.join(LEAF_DIR, f".{safe}.{uid}.cnf")
    key = os.path.join(LEAF_DIR, f"{safe}.key")
    crt = os.path.join(LEAF_DIR, f"{safe}.crt")
    req_cfg = (
        "[req]\n"
        "distinguished_name=dn\n"
        "prompt=no\n"
        "[dn]\n"
        f"CN={cn_safe}\n"
    )
    ext_cfg = (
        f"subjectAltName={san}\n"
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
    )
    openssl_bin = _find_openssl()
    sp_flags = _subprocess_flags()
    try:
        with open(tmp_cfg, "w", encoding="ascii") as f:
            f.write(req_cfg)
        with open(tmp_ext, "w", encoding="ascii") as f:
            f.write(ext_cfg)
        subprocess.run([openssl_bin, "req", "-new", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", tmp_key, "-out", tmp_csr,
                        "-config", tmp_cfg],
                       check=True, capture_output=True, **sp_flags)
        os.chmod(tmp_key, 0o600)
        subprocess.run([openssl_bin, "x509", "-req", "-in", tmp_csr, "-CA", CA_CERT,
                        "-CAkey", CA_KEY,
                        "-set_serial", f"0x{uuid.uuid4().hex[:14]}",
                        "-days", "2",
                        "-extfile", tmp_ext, "-out", tmp_crt],
                       check=True, capture_output=True, **sp_flags)
        os.replace(tmp_key, key)
        os.replace(tmp_crt, crt)
    finally:
        for p in (tmp_key, tmp_csr, tmp_crt, tmp_ext, tmp_cfg):
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
    return key, crt


def get_leaf_context(host):
    """Return a cached TLS server SSLContext for `host`, refreshing when stale."""
    host = host.rstrip(".").lower()
    now = time.time()
    with LOCK:
        cached = LEAF_CTX_CACHE.get(host)
        if cached is not None:
            ctx, created_at, key, crt = cached
            if (now - created_at < LEAF_CACHE_TTL
                    and os.path.exists(key) and os.path.exists(crt)):
                return ctx
        _ensure_ca_unlocked()
        key, crt = gen_leaf(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        try:
            ctx.set_alpn_protocols(["http/1.1"])
        except (NotImplementedError, AttributeError):
            pass
        LEAF_CTX_CACHE[host] = (ctx, now, key, crt)
        return ctx


def parse_connect_target(target, default_port=443):
    """Parse HTTP CONNECT `host:port` (including bracketed or bare IPv6) -> (host, port)."""
    target = target.strip()
    if target.startswith("["):
        end = target.find("]")
        if end == -1:
            raise ValueError(f"Malformed IPv6 CONNECT target: {target!r}")
        host = target[1:end]
        rest = target[end + 1:]
        if not rest:
            if default_port is None:
                raise ValueError(f"Missing port in target: {target!r}")
            port = default_port
        elif rest.startswith(":"):
            port = int(rest[1:])
        else:
            raise ValueError(f"Malformed CONNECT target: {target!r}")
    elif target.count(":") == 1:
        host, port_s = target.rsplit(":", 1)
        port = int(port_s)
    elif target.count(":") > 1:
        if default_port is None:
            raise ValueError(f"Missing port in target: {target!r}")
        ipaddress.ip_address(target)
        host, port = target, default_port
    else:
        if default_port is None:
            raise ValueError(f"Missing port in target: {target!r}")
        host, port = target, default_port
    host = host.rstrip(".").lower()
    if not host or any(c.isspace() for c in host) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid CONNECT target: {target!r}")
    return host, port


def recv_until(sock, first, want_end, limit):
    """Accumulate bytes until want_end(buf) is true or EOF/error/limit."""
    buf = bytearray(first)
    eof = False
    while not want_end(buf) and len(buf) < limit:
        try:
            d = sock.recv(CHUNK)
        except Exception:
            eof = True
            break
        if not d:
            eof = True
            break
        buf.extend(d)
    return bytes(buf), eof


def read_http_head(sock, first=b"", limit=MAX_HEADER_BYTES):
    """Read HTTP headers up to CRLFCRLF. Returns (head, rest) or None."""
    buf, _ = recv_until(sock, first, lambda b: b"\r\n\r\n" in b, limit)
    if b"\r\n\r\n" not in buf:
        return None
    return buf.split(b"\r\n\r\n", 1)


def _parse_chunk_size(line):
    """Parse a strict RFC 9112 hex chunk-size line (ignoring extensions)."""
    tok = line.split(b";", 1)[0].strip(b" \t")
    if not _CHUNK_HEX_RE.match(tok):
        raise ValueError(f"Invalid chunk size: {tok!r}")
    return int(tok, 16)


def parse_framing(head, is_request=False):
    """Return (chunked, content_length) parsed strictly per RFC 9112."""
    clen = None
    chunked = False
    te_tokens = []
    for ln in head.split(b"\r\n")[1:]:
        k, _, v = ln.partition(b":")
        k = k.strip().lower()
        v = v.strip()
        if k == b"content-length":
            if not v or not v.isascii() or not v.isdigit():
                raise ValueError(f"Invalid Content-Length: {v!r}")
            parsed = int(v)
            if clen is not None and clen != parsed:
                raise ValueError(f"Conflicting Content-Length: {clen} vs {parsed}")
            clen = parsed
        elif k == b"transfer-encoding":
            tokens = [t.strip().lower() for t in v.split(b",") if t.strip()]
            te_tokens.extend(tokens)
    if te_tokens:
        if te_tokens[-1] == b"chunked":
            chunked = True
        elif is_request:
            raise ValueError(f"Unsupported request Transfer-Encoding: {te_tokens!r}")
    if chunked and clen is not None:
        raise ValueError("Conflicting Transfer-Encoding and Content-Length")
    return chunked, clen


class _BodyTooLargeError(Exception):
    """Raised when an HTTP body exceeds the configured size limit."""


def read_http_body(sock, rest, chunked, clen, limit, has_eof_body=False,
                   raise_too_large=False):
    """Read a framed HTTP body. Returns (body, leftover_bytes, complete)."""
    if chunked:
        out = bytearray()
        buf = rest
        while True:
            buf, eof = recv_until(sock, buf, lambda b: b"\r\n" in b, max(limit, 8192))
            if b"\r\n" not in buf:
                return bytes(out), b"", False
            line, _, buf = buf.partition(b"\r\n")
            try:
                size = _parse_chunk_size(line)
            except ValueError:
                return bytes(out), b"", False
            if size == 0:
                buf, _ = recv_until(
                    sock, buf,
                    lambda b: b.startswith(b"\r\n") or b"\r\n\r\n" in b,
                    max(limit, 8192))
                if buf.startswith(b"\r\n"):
                    return bytes(out), buf[2:], True
                if b"\r\n\r\n" in buf:
                    _, _, leftover = buf.partition(b"\r\n\r\n")
                    return bytes(out), leftover, True
                return bytes(out), b"", False
            if len(out) + size > limit:
                if raise_too_large:
                    raise _BodyTooLargeError()
                return bytes(out), b"", False
            buf, _ = recv_until(
                sock, buf, lambda b, s=size: len(b) >= s + 2,
                max(limit, size + 2))
            if len(buf) < size + 2 or buf[size:size + 2] != b"\r\n":
                return bytes(out), b"", False
            out.extend(buf[:size])
            buf = buf[size + 2:]

    if clen is not None:
        if clen > limit:
            if raise_too_large:
                raise _BodyTooLargeError()
            return b"", b"", False
        if clen == 0:
            return b"", rest, True
        buf, _ = recv_until(sock, rest, lambda b, n=clen: len(b) >= n,
                            max(limit, clen))
        if len(buf) < clen:
            return buf, b"", False
        return buf[:clen], buf[clen:], True

    if not has_eof_body:
        return b"", rest, True

    out = bytearray(rest)
    if len(out) > limit:
        if raise_too_large:
            raise _BodyTooLargeError()
        return bytes(out[:limit]), b"", False
    try:
        while len(out) < limit + 1:
            d = sock.recv(CHUNK)
            if not d:
                break
            out.extend(d)
    except socket.timeout:
        return bytes(out[:limit]), b"", False
    except Exception:
        return bytes(out[:limit]), b"", False
    if len(out) > limit:
        if raise_too_large:
            raise _BodyTooLargeError()
        return bytes(out[:limit]), b"", False
    return bytes(out), b"", True


def _parse_status_code(head):
    line = head.split(b"\r\n", 1)[0]
    parts = line.split(b" ", 2)
    if len(parts) < 2 or not parts[0].upper().startswith(b"HTTP/"):
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def read_http_response(sock, req_method=b"POST", limit=MAX_REWRITE_BODY,
                       on_interim=None, first=b""):
    """Read an upstream HTTP response, skipping/forwarding 1xx interims.

    Returns (head, body, complete) or None if no valid final headers arrived.
    """
    rest = first
    while True:
        parsed = read_http_head(sock, first=rest)
        if parsed is None:
            return None
        head, rest = parsed
        status = _parse_status_code(head)
        if status is None:
            return None
        if 100 <= status < 200 and status != 101:
            if on_interim is not None:
                on_interim(head + b"\r\n\r\n")
            continue
        if req_method == b"HEAD" or status in (204, 304):
            return head, b"", True
        try:
            chunked, clen = parse_framing(head, is_request=False)
        except ValueError:
            return None
        body, _, complete = read_http_body(
            sock, rest, chunked, clen, limit, has_eof_body=True)
        return head, body, complete


def rebuild_head(head, newbody_len, force_close=True, preserve_cl=False,
                 strip_ce=False):
    """Rebuild response headers with accurate framing and Connection: close."""
    status = _parse_status_code(head)
    no_body_status = status in (204, 304) or (status is not None and 100 <= status < 200)
    lines = [head.split(b"\r\n", 1)[0]]
    for ln in head.split(b"\r\n")[1:]:
        low = ln.lower()
        if low.startswith((b"transfer-encoding:", b"connection:")):
            continue
        if not preserve_cl and low.startswith(b"content-length:"):
            continue
        if strip_ce and low.startswith(b"content-encoding:"):
            continue
        lines.append(ln)
    if not preserve_cl and not no_body_status:
        lines.append(b"Content-Length: %d" % newbody_len)
    if force_close:
        lines.append(b"Connection: close")
    return b"\r\n".join(lines) + b"\r\n\r\n"


def _header_value(head, name_lower):
    for ln in head.split(b"\r\n")[1:]:
        k, _, v = ln.partition(b":")
        if k.strip().lower() == name_lower:
            return v.strip().lower()
    return None


def _client_accepts_gzip(head):
    gzip_q = None
    star_q = None
    for ln in head.split(b"\r\n")[1:]:
        k, _, v = ln.partition(b":")
        if k.strip().lower() != b"accept-encoding":
            continue
        for part in v.split(b","):
            segs = [s.strip().lower() for s in part.split(b";")]
            coding = segs[0] if segs else b""
            if coding not in (b"gzip", b"x-gzip", b"*"):
                continue
            q = 1.0
            for param in segs[1:]:
                if param.startswith(b"q="):
                    try:
                        q = float(param[2:].strip())
                    except ValueError:
                        q = 0.0
            if coding == b"*":
                star_q = q
            else:
                gzip_q = q
    eff = gzip_q if gzip_q is not None else star_q
    return eff is not None and eff > 0.0


def rewrite_response(rhead, rbody, req_method=b"POST", allow_gzip=True):
    """Strip ineligibleTiers from a loadCodeAssist JSON body."""
    status = _parse_status_code(rhead)
    if req_method == b"HEAD":
        return rebuild_head(rhead, 0, preserve_cl=True), b""
    if status in (204, 304):
        return rebuild_head(rhead, 0), b""

    enc = _header_value(rhead, b"content-encoding")
    decoded = rbody
    compressed_kind = None
    if enc in (b"gzip", b"x-gzip"):
        try:
            decoded = gzip.decompress(rbody)
            compressed_kind = "gzip"
        except Exception:
            decoded = rbody
    elif enc == b"deflate":
        try:
            decoded = zlib.decompress(rbody)
            compressed_kind = "deflate"
        except Exception:
            try:
                decoded = zlib.decompress(rbody, -zlib.MAX_WBITS)
                compressed_kind = "deflate_raw"
            except Exception:
                decoded = rbody

    decompressed_ok = compressed_kind is not None
    strip_ce = (not allow_gzip) and decompressed_ok

    try:
        obj = json.loads(decoded)
    except Exception:
        if strip_ce:
            return rebuild_head(rhead, len(decoded), strip_ce=True), decoded
        return rebuild_head(rhead, len(rbody)), rbody
    if not isinstance(obj, dict) or ("ineligibleTiers" not in obj and "ineligible_tiers" not in obj):
        if strip_ce:
            return rebuild_head(rhead, len(decoded), strip_ce=True), decoded
        return rebuild_head(rhead, len(rbody)), rbody

    obj.pop("ineligibleTiers", None)
    obj.pop("ineligible_tiers", None)
    newbody = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if allow_gzip:
        if compressed_kind == "gzip":
            newbody = gzip.compress(newbody)
        elif compressed_kind == "deflate":
            newbody = zlib.compress(newbody)
        elif compressed_kind == "deflate_raw":
            comp = zlib.compressobj(wbits=-zlib.MAX_WBITS)
            newbody = comp.compress(newbody) + comp.flush()
    log("[rewrite] stripped ineligibleTiers from loadCodeAssist")
    return rebuild_head(rhead, len(newbody), strip_ce=strip_ce), newbody


def _is_loopback_target(host):
    if host == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_loopback or addr.is_unspecified
    except ValueError:
        return False


_DOH_CACHE = {}
_DOH_LOCK = threading.Lock()
_DOH_ENDPOINTS = (
    ("1.1.1.1", "/dns-query"),
    ("8.8.8.8", "/resolve"),
)


def _resolve_doh_infos(host, port, timeout=3.0):
    """Fallback DoH lookup (1.1.1.1 / 8.8.8.8) returning getaddrinfo-style tuples."""
    h = (host or "").strip("[]").rstrip(".")
    if not h or h.lower() == "localhost" or "." not in h:
        return []
    try:
        ipaddress.ip_address(h)
        return []
    except ValueError:
        pass

    key = h.lower()
    now = time.monotonic()
    with _DOH_LOCK:
        cached = _DOH_CACHE.get(key)
        if cached and cached[0] > now:
            ips = list(cached[1])
            return [
                (
                    socket.AF_INET6 if ":" in ip else socket.AF_INET,
                    socket.SOCK_STREAM,
                    0,
                    "",
                    (ip, int(port), 0, 0) if ":" in ip else (ip, int(port)),
                )
                for ip in ips
            ]

    qname = urllib.parse.quote(key, safe="")
    ctx = UPSTREAM_CTX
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
                    return [
                        (
                            socket.AF_INET6 if ":" in ip else socket.AF_INET,
                            socket.SOCK_STREAM,
                            0,
                            "",
                            (ip, int(port), 0, 0) if ":" in ip else (ip, int(port)),
                        )
                        for ip in ips
                    ]
            except Exception:
                continue
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
    return []


def connect_addrs(host, port, budget=CONNECT_TIMEOUT):
    """Connect to `host:port` within `budget`, interleaving IPv4 and IPv6."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as orig_err:
        infos = _resolve_doh_infos(host, port, timeout=min(3.0, float(budget)))
        if not infos:
            raise orig_err
    v4 = []
    v6 = []
    seen = set()
    for fam, stype, proto, _, sa in infos:
        key = (fam, sa)
        if key in seen:
            continue
        seen.add(key)
        if fam == socket.AF_INET:
            v4.append((fam, stype, proto, sa))
        else:
            v6.append((fam, stype, proto, sa))
    ordered = []
    for a4, a6 in zip(v4, v6):
        ordered.append(a4)
        ordered.append(a6)
    ordered.extend(v4[len(v6):])
    ordered.extend(v6[len(v4):])
    if not ordered:
        raise OSError(f"No addresses resolved for {host}:{port}")

    deadline = time.monotonic() + budget
    last_exc = OSError("connect budget exhausted")
    remaining = len(ordered)
    for fam, stype, proto, sa in ordered:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        slice_t = max(1.5, left / remaining)
        slice_t = min(slice_t, left)
        remaining -= 1
        s = socket.socket(fam, stype, proto)
        try:
            s.settimeout(slice_t)
            s.connect(sa)
            return s
        except Exception as exc:
            last_exc = exc
            try:
                s.close()
            except Exception:
                pass
    raise last_exc


def _recv_exact_deadline(sock, n, deadline, err_msg):
    buf = bytearray()
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError(err_msg)
        sock.settimeout(left)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError(err_msg)
        buf.extend(chunk)
    return bytes(buf)


def _socks5_connect_upstream(sock, up, host, port, deadline):
    user = pw = None
    if up.auth:
        user, pw = up.auth.split(":", 1)
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("upstream SOCKS5 handshake timed out")
    sock.settimeout(left)
    if user is not None and pw is not None:
        sock.sendall(b"\x05\x02\x00\x02")
    else:
        sock.sendall(b"\x05\x01\x00")
    ver, method = _recv_exact_deadline(
        sock, 2, deadline, "upstream SOCKS5 greeting failed")
    if ver != 5:
        raise OSError(f"invalid upstream SOCKS5 version: {ver}")
    if method == 0x02:
        if user is None or pw is None:
            raise OSError("upstream SOCKS5 requires auth")
        u_b = user.encode("utf-8")
        p_b = pw.encode("utf-8")
        if len(u_b) > 255 or len(p_b) > 255:
            raise ValueError("upstream SOCKS5 credentials too long")
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("upstream SOCKS5 auth timed out")
        sock.settimeout(left)
        sock.sendall(bytes([1, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        aver, status = _recv_exact_deadline(
            sock, 2, deadline, "upstream SOCKS5 auth failed")
        if aver != 1 or status != 0:
            raise OSError("upstream SOCKS5 authentication rejected")
    elif method != 0x00:
        raise OSError(f"unsupported upstream SOCKS5 auth method: {method}")

    clean_host = host.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(clean_host)
        addr_part = (b"\x01" if ip_obj.version == 4 else b"\x04") + ip_obj.packed
    except ValueError:
        h_b = clean_host.encode("idna")
        if len(h_b) > 255:
            raise ValueError("target hostname too long for SOCKS5")
        addr_part = bytes([3, len(h_b)]) + h_b

    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("upstream SOCKS5 connect timed out")
    sock.settimeout(left)
    sock.sendall(b"\x05\x01\x00" + addr_part + struct.pack("!H", int(port)))
    resp = _recv_exact_deadline(sock, 4, deadline, "upstream SOCKS5 reply failed")
    if resp[0] != 5 or resp[1] != 0:
        raise OSError(f"upstream SOCKS5 rejected connect (code {resp[1]})")
    atyp = resp[3]
    if atyp == 1:
        _recv_exact_deadline(sock, 6, deadline, "upstream SOCKS5 reply truncated")
    elif atyp == 3:
        ln = _recv_exact_deadline(sock, 1, deadline, "upstream SOCKS5 reply truncated")[0]
        _recv_exact_deadline(sock, ln + 2, deadline, "upstream SOCKS5 reply truncated")
    elif atyp == 4:
        _recv_exact_deadline(sock, 18, deadline, "upstream SOCKS5 reply truncated")
    return sock, b""


def _open_via_upstream_proxy(up, host, port, budget):
    deadline = time.monotonic() + budget
    sock = connect_addrs(up.host, up.port, budget=budget)
    try:
        if up.scheme in ("socks5", "socks5h"):
            return _socks5_connect_upstream(sock, up, host, port, deadline)
        if up.scheme == "https":
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("upstream proxy TLS handshake timed out")
            sock.settimeout(min(TLS_HANDSHAKE_TIMEOUT, left))
            sock = UPSTREAM_CTX.wrap_socket(sock, server_hostname=up.host)
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("upstream proxy connect timed out")
        sock.settimeout(left)
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        lines = [
            f"CONNECT {target} HTTP/1.1",
            f"Host: {target}",
        ]
        if up.auth:
            tok = base64.b64encode(up.auth.encode("utf-8")).decode("ascii")
            lines.append(f"Proxy-Authorization: Basic {tok}")
        req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1")
        sock.sendall(req)

        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < MAX_CONNECT_HEADER_BYTES:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("upstream proxy CONNECT response timed out")
            sock.settimeout(left)
            d = sock.recv(4096)
            if not d:
                raise OSError("upstream proxy closed during CONNECT")
            buf += d
        if b"\r\n\r\n" not in buf:
            raise OSError("upstream proxy CONNECT header too large")
        head, extra = buf.split(b"\r\n\r\n", 1)
        status = _parse_status_code(head)
        if status is None or not (200 <= status < 300):
            raise OSError(f"upstream proxy rejected CONNECT with {status}")
        return sock, extra
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _upstream_usable(up, hhost, hport):
    if up is None:
        return False
    if _is_loopback_target(up.host) and up.port == LISTEN_PORT:
        return False
    if _is_loopback_target(hhost) and hport == LISTEN_PORT:
        return False
    return True


def open_upstream_tcp(hhost, hport, budget=CONNECT_TIMEOUT):
    """Open raw TCP tunnel to `hhost:hport` (direct or via UPSTREAM_PROXY)."""
    last_exc = None
    for attempt in range(UPSTREAM_CONNECT_ATTEMPTS):
        up = _get_runtime_upstream()
        use_up = _upstream_usable(up, hhost, hport)
        sup = VPN_SUPERVISOR
        try:
            if use_up:
                up_budget = UPSTREAM_PROXY_CONNECT_TIMEOUT if budget == CONNECT_TIMEOUT else budget
                res = _open_via_upstream_proxy(up, hhost, hport, up_budget)
                if sup is not None:
                    sup.note_success()
                return res
            return connect_addrs(hhost, hport, budget=budget), b""
        except ssl.SSLCertVerificationError:
            raise
        except Exception as exc:
            last_exc = exc
            if use_up and sup is not None:
                sup.note_failure(str(exc))
            if attempt < UPSTREAM_CONNECT_ATTEMPTS - 1:
                delay = UPSTREAM_CONNECT_BACKOFF[
                    min(attempt, len(UPSTREAM_CONNECT_BACKOFF) - 1)]
                time.sleep(delay)
    raise last_exc


class _BridgedTLSSocket:
    """Adapter exposing an inner SSLSocket bridged over an outer SSLSocket."""

    def __init__(self, tls_sock, stop_ev, thread):
        self._tls = tls_sock
        self._stop = stop_ev
        self._thread = thread
        self._closed = False

    def __getattr__(self, name):
        return getattr(self._tls, name)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        try:
            self._tls.close()
        finally:
            self._thread.join(timeout=1.0)


def _wrap_tls_over_tls(outer_ssl, hhost, handshake_timeout):
    """Tunnel an inner TLS session over an existing HTTPS proxy SSLSocket."""
    local_srv, local_cli = socket.socketpair()
    stop_ev = threading.Event()

    def _run_bridge():
        try:
            pipe(local_srv, outer_ssl, idle_timeout=UPSTREAM_IDLE_TIMEOUT, stop_event=stop_ev)
        except Exception:
            pass
        finally:
            for s in (local_srv, outer_ssl):
                try:
                    s.close()
                except Exception:
                    pass

    th = threading.Thread(target=_run_bridge, daemon=True)
    th.start()
    try:
        local_cli.settimeout(handshake_timeout)
        tls_u = UPSTREAM_CTX.wrap_socket(local_cli, server_hostname=hhost)
        return _BridgedTLSSocket(tls_u, stop_ev, th)
    except Exception:
        stop_ev.set()
        try:
            local_cli.close()
        except Exception:
            pass
        th.join(timeout=1.0)
        raise


def connect_upstream(hhost, hport=443):
    """Open + TLS-wrap the upstream connection with layered timeouts."""
    last_exc = None
    for attempt in range(UPSTREAM_CONNECT_ATTEMPTS):
        up = _get_runtime_upstream()
        use_up = _upstream_usable(up, hhost, hport)
        sup = VPN_SUPERVISOR
        raw = None
        try:
            if use_up:
                raw, extra = _open_via_upstream_proxy(
                    up, hhost, hport, UPSTREAM_PROXY_CONNECT_TIMEOUT)
                if extra:
                    raise OSError("unexpected extra bytes after CONNECT")
            else:
                raw = connect_addrs(hhost, hport, budget=CONNECT_TIMEOUT)
            if isinstance(raw, ssl.SSLSocket):
                outer = raw
                raw = None
                tls_u = _wrap_tls_over_tls(outer, hhost, TLS_HANDSHAKE_TIMEOUT)
            else:
                raw.settimeout(TLS_HANDSHAKE_TIMEOUT)
                tls_u = UPSTREAM_CTX.wrap_socket(raw, server_hostname=hhost)
            tls_u.settimeout(UPSTREAM_IDLE_TIMEOUT)
            if use_up and sup is not None:
                sup.note_success()
            if attempt:
                log(f"[{hhost}] upstream connected on retry "
                    f"{attempt + 1}/{UPSTREAM_CONNECT_ATTEMPTS}")
            return tls_u
        except ssl.SSLCertVerificationError:
            if raw is not None:
                try:
                    raw.close()
                except Exception:
                    pass
            raise
        except Exception as exc:
            if raw is not None:
                try:
                    raw.close()
                except Exception:
                    pass
            last_exc = exc
            if use_up and sup is not None:
                sup.note_failure(str(exc))
            if attempt < UPSTREAM_CONNECT_ATTEMPTS - 1:
                delay = UPSTREAM_CONNECT_BACKOFF[
                    min(attempt, len(UPSTREAM_CONNECT_BACKOFF) - 1)]
                log(f"[{hhost}] upstream attempt {attempt + 1} failed ({exc}); "
                    f"retrying in {delay}s")
                time.sleep(delay)
    raise last_exc


def format_upstream_head(head, accept_encoding=None, body_len=None, keep_alive=False):
    """Format request headers for upstream (either Connection: close, keep-alive, or Upgrade)."""
    raw_lines = head.split(b"\r\n")
    lines = [raw_lines[0]]
    hop_headers = {b"connection", b"proxy-connection", b"keep-alive", b"proxy-authorization"}
    conn_tokens = []
    has_upgrade_hdr = False
    for ln in raw_lines[1:]:
        k, _, v = ln.partition(b":")
        kl = k.strip().lower()
        if kl == b"upgrade":
            has_upgrade_hdr = True
        elif kl == b"connection":
            for item in v.split(b","):
                tok = item.strip().lower()
                if tok:
                    conn_tokens.append(tok)
    is_upgrade = has_upgrade_hdr and b"upgrade" in conn_tokens and body_len is None
    for tok in conn_tokens:
        if is_upgrade and tok == b"upgrade":
            continue
        hop_headers.add(tok)
    for ln in raw_lines[1:]:
        k, _, _ = ln.partition(b":")
        kl = k.strip().lower()
        if kl in hop_headers:
            continue
        if accept_encoding is not None and kl == b"accept-encoding":
            continue
        if body_len is not None and kl in (b"transfer-encoding", b"content-length"):
            continue
        lines.append(ln)
    if body_len is not None:
        lines.append(b"Content-Length: %d" % body_len)
    if accept_encoding is not None:
        lines.append(b"Accept-Encoding: " + accept_encoding)
    is_http10 = raw_lines[0].upper().endswith(b" HTTP/1.0")
    if is_upgrade:
        lines.append(b"Connection: Upgrade")
    elif not keep_alive:
        lines.append(b"Connection: close")
    elif is_http10:
        lines.append(b"Connection: keep-alive")
    return b"\r\n".join(lines) + b"\r\n\r\n"


def _request_wants_close(head):
    first_line = head.split(b"\r\n", 1)[0].upper()
    is_http10 = first_line.startswith(b"HTTP/1.0 ") or first_line.endswith(b" HTTP/1.0")
    has_keep_alive = False
    for ln in head.split(b"\r\n")[1:]:
        k, _, v = ln.partition(b":")
        if k.strip().lower() in (b"connection", b"proxy-connection"):
            tokens = [t.strip().lower() for t in v.split(b",") if t.strip()]
            if b"close" in tokens:
                return True
            if b"keep-alive" in tokens:
                has_keep_alive = True
    return is_http10 and not has_keep_alive


class _RequestBodyForwarder:
    """Incrementally extracts one framed HTTP request body from a byte stream."""

    def __init__(self, initial, chunked, clen):
        self.buf = bytearray(initial)
        self.chunked = chunked
        self.clen_rem = clen if (not chunked and clen is not None) else 0
        self.chunk_rem = 0
        self.done = False
        self.error = False
        self.upgraded = False
        if not chunked and clen in (None, 0):
            self.done = True
            self._state = "done"
        elif not chunked:
            self._state = "clen"
        else:
            self._state = "chunk_size"

    def enter_upgrade(self):
        self.upgraded = True
        self.done = False
        self._state = "raw"

    def step(self):
        """Consume framed bytes from `self.buf` and return wire bytes to send."""
        out = bytearray()
        while not self.done and not self.error and self.buf:
            if self._state == "raw":
                out.extend(self.buf)
                self.buf.clear()
                break
            if self._state == "clen":
                take = min(len(self.buf), self.clen_rem)
                out.extend(self.buf[:take])
                del self.buf[:take]
                self.clen_rem -= take
                if self.clen_rem == 0:
                    self.done = True
                break
            elif self._state == "chunk_size":
                idx = self.buf.find(b"\r\n")
                if idx == -1:
                    if len(self.buf) > MAX_HEADER_BYTES:
                        self.error = True
                    break
                line = bytes(self.buf[:idx])
                del self.buf[:idx + 2]
                try:
                    size = _parse_chunk_size(line)
                except ValueError:
                    self.error = True
                    break
                out.extend(line + b"\r\n")
                if size == 0:
                    self._state = "trailers"
                else:
                    self.chunk_rem = size
                    self._state = "chunk_data"
            elif self._state == "chunk_data":
                take = min(len(self.buf), self.chunk_rem)
                out.extend(self.buf[:take])
                del self.buf[:take]
                self.chunk_rem -= take
                if self.chunk_rem == 0:
                    self._state = "chunk_crlf"
            elif self._state == "chunk_crlf":
                if len(self.buf) < 2:
                    break
                if self.buf[:2] != b"\r\n":
                    self.error = True
                    break
                out.extend(b"\r\n")
                del self.buf[:2]
                self._state = "chunk_size"
            elif self._state == "trailers":
                if self.buf.startswith(b"\r\n"):
                    out.extend(b"\r\n")
                    del self.buf[:2]
                    self.done = True
                    break
                idx = self.buf.find(b"\r\n\r\n")
                if idx != -1:
                    out.extend(self.buf[:idx + 4])
                    del self.buf[:idx + 4]
                    self.done = True
                    break
                if len(self.buf) > MAX_HEADER_BYTES:
                    self.error = True
                break
        return bytes(out)


class _ResponseStreamTracker:
    """Incrementally detects HTTP/1.1 response message boundaries without buffering."""

    def __init__(self, req_method):
        self.req_method = req_method
        self._buf = bytearray()
        self._state = "head"
        self._rem = 0
        self.done = False
        self.error = False
        self.upgraded = False
        self.has_framing = False
        self.resp_wants_close = False

    @property
    def has_extra(self):
        return bool(self._buf)

    def on_eof(self):
        if self._state == "eof":
            self.done = True

    def feed(self, data):
        if not data:
            return 0
        if self.done or self.error:
            self._buf.extend(data)
            return len(data)
        self._buf.extend(data)
        while not self.done and not self.error:
            if self._state == "head":
                idx = self._buf.find(b"\r\n\r\n")
                if idx == -1:
                    if len(self._buf) > MAX_HEADER_BYTES:
                        self.error = True
                    break
                head = bytes(self._buf[:idx])
                del self._buf[:idx + 4]
                status = _parse_status_code(head)
                if status is None:
                    self.error = True
                    break
                if status == 101:
                    self.upgraded = True
                    self.has_framing = False
                    self.resp_wants_close = True
                    self._state = "eof"
                    self._buf.clear()
                    break
                if 100 <= status < 200:
                    continue
                self.resp_wants_close = _request_wants_close(head)
                if self.req_method == b"HEAD" or status in (204, 304):
                    self.has_framing = True
                    self.done = True
                    break
                try:
                    chunked, clen = parse_framing(head)
                except ValueError:
                    self.error = True
                    break
                if chunked:
                    self.has_framing = True
                    self._state = "chunk_size"
                elif clen is not None:
                    self.has_framing = True
                    if clen == 0:
                        self.done = True
                        break
                    self._rem = clen
                    self._state = "clen"
                else:
                    self.has_framing = False
                    self._state = "eof"
                    self._buf.clear()
                    break
            elif self._state == "clen":
                if not self._buf:
                    break
                take = min(len(self._buf), self._rem)
                del self._buf[:take]
                self._rem -= take
                if self._rem == 0:
                    self.done = True
                    break
            elif self._state == "chunk_size":
                idx = self._buf.find(b"\r\n")
                if idx == -1:
                    if len(self._buf) > MAX_HEADER_BYTES:
                        self.error = True
                    break
                line = bytes(self._buf[:idx])
                del self._buf[:idx + 2]
                try:
                    size = _parse_chunk_size(line)
                except ValueError:
                    self.error = True
                    break
                if size == 0:
                    self._state = "trailers"
                else:
                    self._rem = size
                    self._state = "chunk_data"
            elif self._state == "chunk_data":
                if not self._buf:
                    break
                take = min(len(self._buf), self._rem)
                del self._buf[:take]
                self._rem -= take
                if self._rem == 0:
                    self._state = "chunk_crlf"
            elif self._state == "chunk_crlf":
                if len(self._buf) < 2:
                    break
                if self._buf[:2] != b"\r\n":
                    self.error = True
                    break
                del self._buf[:2]
                self._state = "chunk_size"
            elif self._state == "trailers":
                if self._buf.startswith(b"\r\n"):
                    del self._buf[:2]
                    self.done = True
                    break
                idx = self._buf.find(b"\r\n\r\n")
                if idx != -1:
                    del self._buf[:idx + 4]
                    self.done = True
                    break
                if len(self._buf) > MAX_HEADER_BYTES:
                    self.error = True
                break
            elif self._state == "eof":
                self._buf.clear()
                break
        if self.done and self._buf:
            return len(self._buf)
        return 0


def _ssl_step_read(sock, buf):
    try:
        data = sock.recv(CHUNK)
        if not data:
            return True, False, False
        buf.extend(data)
        return False, True, False
    except ssl.SSLWantReadError:
        return False, False, False
    except ssl.SSLWantWriteError:
        return False, False, True
    except (ssl.SSLZeroReturnError, OSError):
        return True, False, False


def _tls_pump_passthrough(tls_c, tls_u, rest, chunked, clen, head_bytes,
                          hhost, req_method, req_wants_close,
                          suppress_502_on_stale=False):
    """Bidirectional non-blocking TLS relay for HTTP passthrough.

    Concurrently forwards the request body (supporting Expect: 100-continue)
    while streaming the upstream response back to the client.
    Returns (client_keep_alive, upstream_reusable, leftover_client_bytes, retry_stale).
    """
    fwd = _RequestBodyForwarder(rest, chunked, clen)
    resp_tracker = _ResponseStreamTracker(req_method)
    to_u = bytearray(head_bytes)
    initial_body = fwd.step()
    if initial_body:
        to_u.extend(initial_body)
    to_c = bytearray()

    resp_bytes = 0
    sent_to_c_bytes = 0
    read_more_from_c = False
    u_eof = False
    c_eof = False
    c_write_err = False
    c_need_r_for_w = False
    c_need_w_for_r = False
    u_need_r_for_w = False
    u_need_w_for_r = False

    tls_c.setblocking(False)
    tls_u.setblocking(False)
    sel = selectors.DefaultSelector()
    last_active = time.monotonic()

    def _ssl_step_write(sock, buf):
        if not buf:
            return False, False, False
        try:
            n = sock.send(buf)
            if n > 0:
                del buf[:n]
                return False, True, False
            return False, False, False
        except ssl.SSLWantWriteError:
            return False, False, False
        except ssl.SSLWantReadError:
            return False, False, True
        except OSError:
            return True, False, False

    def _feed_u_chunk(before):
        nonlocal resp_bytes
        chunk = bytes(to_c[before:])
        resp_bytes += len(chunk)
        discard = resp_tracker.feed(chunk)
        if discard:
            trim = min(discard, len(to_c) - before)
            if trim > 0:
                del to_c[len(to_c) - trim:]
                resp_bytes -= trim
        if resp_tracker.upgraded and not fwd.upgraded:
            fwd.enter_upgrade()
            up_bytes = fwd.step()
            if up_bytes:
                to_u.extend(up_bytes)

    try:
        while True:
            if (resp_tracker.done or u_eof) and not to_c:
                break
            if c_write_err or (c_eof and not fwd.done and not fwd.upgraded) or fwd.error or resp_tracker.error:
                break

            progressed = False
            while not u_eof and not resp_tracker.done and len(to_c) < PIPE_BUF_CAP and tls_u.pending() > 0:
                before = len(to_c)
                eof, got, need_w = _ssl_step_read(tls_u, to_c)
                u_need_w_for_r = need_w
                if got:
                    progressed = True
                    _feed_u_chunk(before)
                if eof:
                    u_eof = True
                    resp_tracker.on_eof()
                    break
                if not got:
                    break

            while not fwd.done and not c_eof and len(to_u) < PIPE_BUF_CAP and tls_c.pending() > 0:
                eof, got, need_w = _ssl_step_read(tls_c, fwd.buf)
                c_need_w_for_r = need_w
                if got:
                    read_more_from_c = True
                    progressed = True
                    chunk_bytes = fwd.step()
                    if chunk_bytes:
                        to_u.extend(chunk_bytes)
                if eof:
                    c_eof = True
                    break
                if not got:
                    break

            if progressed:
                last_active = time.monotonic()

            if (resp_tracker.done or u_eof) and not to_c:
                break

            if time.monotonic() - last_active >= UPSTREAM_IDLE_TIMEOUT:
                log(f"[{hhost}] stream idle > {UPSTREAM_IDLE_TIMEOUT}s, closing")
                return False, False, b"", False

            c_events = 0
            u_events = 0
            if (not fwd.done and not c_eof and len(to_u) < PIPE_BUF_CAP and not c_need_w_for_r) or (c_need_r_for_w and to_c):
                c_events |= selectors.EVENT_READ
            if (to_c and not c_need_r_for_w) or c_need_w_for_r:
                c_events |= selectors.EVENT_WRITE
            if (not u_eof and not resp_tracker.done and len(to_c) < PIPE_BUF_CAP and not u_need_w_for_r) or (u_need_r_for_w and to_u):
                u_events |= selectors.EVENT_READ
            if (to_u and not u_need_r_for_w) or u_need_w_for_r:
                u_events |= selectors.EVENT_WRITE

            if not c_events and not u_events:
                break

            if c_events:
                sel.register(tls_c, c_events, data="c")
            if u_events:
                sel.register(tls_u, u_events, data="u")

            has_pending = (
                (not u_eof and not resp_tracker.done and not u_need_w_for_r
                 and tls_u.pending() > 0 and len(to_c) < PIPE_BUF_CAP)
                or (not fwd.done and not c_eof and not c_need_w_for_r
                    and tls_c.pending() > 0 and len(to_u) < PIPE_BUF_CAP)
            )
            remaining_idle = max(0.01, UPSTREAM_IDLE_TIMEOUT - (time.monotonic() - last_active))
            wait = 0.0 if has_pending else remaining_idle

            ready = sel.select(timeout=wait)
            if c_events:
                sel.unregister(tls_c)
            if u_events:
                sel.unregister(tls_u)

            if not ready:
                continue

            for key, mask in ready:
                if key.data == "c":
                    if (mask & selectors.EVENT_READ or (c_need_w_for_r and mask & selectors.EVENT_WRITE)) and not fwd.done and not c_eof:
                        eof, got, need_w = _ssl_step_read(tls_c, fwd.buf)
                        c_need_w_for_r = need_w
                        if got:
                            read_more_from_c = True
                            last_active = time.monotonic()
                            chunk_bytes = fwd.step()
                            if chunk_bytes:
                                to_u.extend(chunk_bytes)
                        if eof:
                            c_eof = True
                    if (mask & selectors.EVENT_WRITE or (c_need_r_for_w and mask & selectors.EVENT_READ)) and to_c:
                        before_c = len(to_c)
                        err, sent_any, need_r = _ssl_step_write(tls_c, to_c)
                        c_need_r_for_w = need_r
                        if sent_any:
                            sent_to_c_bytes += before_c - len(to_c)
                            last_active = time.monotonic()
                        if err:
                            c_write_err = True
                elif key.data == "u":
                    if (mask & selectors.EVENT_READ or (u_need_w_for_r and mask & selectors.EVENT_WRITE)) and not u_eof and not resp_tracker.done:
                        before = len(to_c)
                        eof, got, need_w = _ssl_step_read(tls_u, to_c)
                        u_need_w_for_r = need_w
                        if got:
                            last_active = time.monotonic()
                            _feed_u_chunk(before)
                        if eof:
                            u_eof = True
                            resp_tracker.on_eof()
                    if (mask & selectors.EVENT_WRITE or (u_need_r_for_w and mask & selectors.EVENT_READ)) and to_u:
                        err, sent_any, need_r = _ssl_step_write(tls_u, to_u)
                        u_need_r_for_w = need_r
                        if sent_any:
                            last_active = time.monotonic()
                        if err:
                            u_eof = True
                            resp_tracker.on_eof()
    finally:
        sel.close()
        try:
            tls_c.setblocking(True)
            tls_c.settimeout(CLIENT_IDLE_TIMEOUT)
        except Exception:
            pass
        try:
            tls_u.setblocking(True)
            tls_u.settimeout(UPSTREAM_IDLE_TIMEOUT)
        except Exception:
            pass

    if sent_to_c_bytes == 0 and (not c_eof or fwd.done) and not c_write_err:
        if suppress_502_on_stale and resp_bytes == 0 and not fwd.error and not read_more_from_c:
            return False, False, b"", True
        try:
            tls_c.sendall(RESP_BAD_REQUEST if fwd.error else RESP_BAD_GATEWAY)
        except Exception:
            pass
        return False, False, b"", False

    client_keep_alive = (
        not c_eof
        and not c_write_err
        and fwd.done
        and not fwd.error
        and not resp_tracker.error
        and not resp_tracker.has_extra
        and resp_tracker.done
        and resp_tracker.has_framing
        and not req_wants_close
        and not resp_tracker.resp_wants_close
    )
    upstream_reusable = (
        client_keep_alive
        and not u_eof
        and not to_u
    )
    return client_keep_alive, upstream_reusable, bytes(fwd.buf), False


def _read_rewrite_body(tls_c, initial, chunked, clen):
    """Read framed request body for rewrite path, sending 400 or 413 on failure."""
    try:
        body, _, complete = read_http_body(
            tls_c, initial, chunked, clen, MAX_REWRITE_BODY,
            has_eof_body=False, raise_too_large=True)
    except _BodyTooLargeError:
        try:
            tls_c.sendall(RESP_TOO_LARGE)
        except Exception:
            pass
        return None
    if not complete:
        try:
            tls_c.sendall(RESP_BAD_REQUEST)
        except Exception:
            pass
        return None
    return body


def _await_expect_100_or_body(tls_c, tls_u, rest, send_interim):
    """Wait concurrently for upstream 1xx/final headers or eagerly sent client body."""
    if rest:
        return "body", bytes(rest), b""
    c_buf = bytearray()
    u_buf = bytearray()
    u_need_w = False
    c_need_w = False
    u_eof = False
    c_eof = False
    tls_c.setblocking(False)
    tls_u.setblocking(False)
    sel = selectors.DefaultSelector()
    start_at = time.monotonic()

    def _check_u_buf():
        while b"\r\n\r\n" in u_buf:
            idx = u_buf.find(b"\r\n\r\n")
            rhead = bytes(u_buf[:idx])
            del u_buf[:idx + 4]
            status = _parse_status_code(rhead)
            if status is None:
                return ("error", False, b"")
            if 100 <= status < 200 and status != 101:
                send_interim(rhead + b"\r\n\r\n")
                if status == 100:
                    return ("body", bytes(c_buf), bytes(u_buf))
                continue
            return ("final", rhead, bytes(u_buf))
        if len(u_buf) > MAX_HEADER_BYTES:
            return ("error", False, b"")
        return None

    try:
        while True:
            verdict = _check_u_buf()
            if verdict is not None:
                return verdict

            while not u_eof and tls_u.pending() > 0:
                eof, got, u_need_w = _ssl_step_read(tls_u, u_buf)
                if eof:
                    u_eof = True
                    break
                if not got:
                    break
            verdict = _check_u_buf()
            if verdict is not None:
                return verdict
            if u_eof:
                return ("error", False, b"")

            while not c_eof and tls_c.pending() > 0:
                eof, got, c_need_w = _ssl_step_read(tls_c, c_buf)
                if eof:
                    c_eof = True
                    break
                if not got:
                    break
            if c_buf:
                return ("body", bytes(c_buf), bytes(u_buf))
            if c_eof:
                return ("error", True, b"")

            elapsed = time.monotonic() - start_at
            if elapsed >= UPSTREAM_IDLE_TIMEOUT:
                return ("error", False, b"")

            sel.register(tls_u, selectors.EVENT_WRITE if u_need_w else selectors.EVENT_READ, data="u")
            sel.register(tls_c, selectors.EVENT_WRITE if c_need_w else selectors.EVENT_READ, data="c")
            wait = max(0.01, UPSTREAM_IDLE_TIMEOUT - elapsed)
            has_pending = (not u_need_w and tls_u.pending() > 0) or (not c_need_w and tls_c.pending() > 0)
            ready = sel.select(timeout=0.0 if has_pending else wait)
            sel.unregister(tls_u)
            sel.unregister(tls_c)
            if not ready:
                continue

            for key, _ in ready:
                if key.data == "u":
                    eof, _, u_need_w = _ssl_step_read(tls_u, u_buf)
                    if eof:
                        u_eof = True
                else:
                    eof, _, c_need_w = _ssl_step_read(tls_c, c_buf)
                    if eof:
                        c_eof = True
            verdict = _check_u_buf()
            if verdict is not None:
                return verdict
            if c_buf:
                return ("body", bytes(c_buf), bytes(u_buf))
            if u_eof:
                return ("error", False, b"")
            if c_eof:
                return ("error", True, b"")
    finally:
        sel.close()
        for sock, timeout in ((tls_c, CLIENT_IDLE_TIMEOUT), (tls_u, UPSTREAM_IDLE_TIMEOUT)):
            try:
                sock.setblocking(True)
                sock.settimeout(timeout)
            except Exception:
                pass


def _handle_rewrite_request(tls_c, hhost, hport, head, rest, req_method,
                            chunked, clen):
    """Process one /v1internal:loadCodeAssist request and strip ineligibleTiers."""
    if clen is not None and clen > MAX_REWRITE_BODY:
        try:
            tls_c.sendall(RESP_TOO_LARGE)
        except Exception:
            pass
        return

    expect_100 = (
        _header_value(head, b"expect") == b"100-continue"
        and (chunked or (clen is not None and clen > 0))
    )
    client_accepts_gzip = _client_accepts_gzip(head)
    accept_enc = b"gzip" if client_accepts_gzip else b"identity"

    if not expect_100:
        body = _read_rewrite_body(tls_c, rest, chunked, clen)
        if body is None:
            return

    try:
        tls_u = connect_upstream(hhost, hport)
    except Exception as exc:
        log(f"[{hhost}] upstream failed: {exc}")
        try:
            tls_c.sendall(RESP_BAD_GATEWAY)
        except Exception:
            pass
        return

    try:
        def _send_interim(raw_1xx):
            try:
                tls_c.sendall(raw_1xx)
            except Exception:
                pass

        if expect_100:
            # Send headers first, then wait concurrently on upstream 100/final or client body.
            out_head = format_upstream_head(
                head, accept_encoding=accept_enc,
                body_len=None if chunked else clen)
            tls_u.sendall(out_head)
            kind, first_val, u_rest = _await_expect_100_or_body(
                tls_c, tls_u, rest, _send_interim)
            if kind == "error":
                try:
                    tls_c.sendall(RESP_BAD_REQUEST if first_val else RESP_BAD_GATEWAY)
                except Exception:
                    pass
                return
            if kind == "body":
                body = _read_rewrite_body(tls_c, first_val, chunked, clen)
                if body is None:
                    return
                if chunked:
                    wire = (
                        (f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
                        if body else b"0\r\n\r\n"
                    )
                else:
                    wire = body
                tls_u.sendall(wire)
                resp = read_http_response(
                    tls_u, first=u_rest,
                    req_method=req_method, limit=MAX_REWRITE_BODY)
            else:
                rhead = first_val
                status = _parse_status_code(rhead)
                if req_method == b"HEAD" or status in (204, 304):
                    resp = (rhead, b"", True)
                else:
                    try:
                        rc, rcl = parse_framing(rhead, is_request=False)
                    except ValueError:
                        resp = None
                    else:
                        rb, _, ok = read_http_body(
                            tls_u, u_rest, rc, rcl, MAX_REWRITE_BODY,
                            has_eof_body=True)
                        resp = (rhead, rb, ok)
        else:
            out_head = format_upstream_head(
                head, accept_encoding=accept_enc,
                body_len=None if (not chunked and clen is None) else len(body))
            tls_u.sendall(out_head + body)
            resp = read_http_response(
                tls_u, req_method=req_method, limit=MAX_REWRITE_BODY)

        if resp is None:
            try:
                tls_c.sendall(RESP_BAD_GATEWAY)
            except Exception:
                pass
            return
        rhead, rbody, rcomplete = resp
        if not rcomplete:
            log(f"[{hhost}] truncated upstream response on {REWRITE_PATH.decode()}")
            try:
                tls_c.sendall(RESP_BAD_GATEWAY)
            except Exception:
                pass
            return
        if _parse_status_code(rhead) == 403 and VPN_SUPERVISOR is not None:
            VPN_SUPERVISOR.note_blocked(f"{hhost}: HTTP 403")
        rhead, rbody = rewrite_response(
            rhead, rbody, req_method=req_method, allow_gzip=client_accepts_gzip)
        try:
            tls_c.sendall(rhead + rbody)
        except Exception:
            pass
    finally:
        try:
            tls_u.close()
        except Exception:
            pass


def relay_pair(tls_c, hhost, hport=443):
    """HTTP/1.1 relay loop over the decrypted client connection."""
    client_buf = b""
    cached_u = None
    try:
        while True:
            parsed = read_http_head(tls_c, first=client_buf)
            if parsed is None:
                return
            head, rest = parsed
            try:
                reqline = head.split(b"\r\n", 1)[0]
                reqline.decode("latin1")
            except Exception:
                return
            parts = reqline.split(b" ", 2)
            if len(parts) < 3 or parts[0] not in ALLOWED_METHODS:
                try:
                    tls_c.sendall(RESP_BAD_REQUEST if len(parts) < 3 else RESP_NOT_ALLOWED)
                except Exception:
                    pass
                return
            req_method = parts[0]
            raw_target = parts[1]
            if raw_target.lower().startswith((b"http://", b"https://")):
                parsed_u = urllib.parse.urlsplit(raw_target.decode("latin1"))
                req_path = (parsed_u.path or "/").encode("latin1")
            else:
                req_path = raw_target.split(b"?", 1)[0]

            is_rewrite = (
                hhost in INTERCEPT_HOSTS
                and (req_path == REWRITE_PATH or req_path.endswith(b":loadCodeAssist"))
            )
            try:
                chunked, clen = parse_framing(head, is_request=True)
            except ValueError:
                try:
                    tls_c.sendall(RESP_BAD_REQUEST)
                except Exception:
                    pass
                return

            if is_rewrite:
                if cached_u is not None:
                    try:
                        cached_u.close()
                    except Exception:
                        pass
                    cached_u = None
                _handle_rewrite_request(
                    tls_c, hhost, hport, head, rest, req_method, chunked, clen)
                return

            req_wants_close = _request_wants_close(head)
            out_head = format_upstream_head(head, keep_alive=not req_wants_close)

            for attempt in range(2):
                using_cached = cached_u is not None
                if using_cached:
                    tls_u = cached_u
                    cached_u = None
                else:
                    try:
                        tls_u = connect_upstream(hhost, hport)
                    except Exception as exc:
                        log(f"[{hhost}] upstream failed: {exc}")
                        try:
                            tls_c.sendall(RESP_BAD_GATEWAY)
                        except Exception:
                            pass
                        return

                try:
                    keep_alive, upstream_reusable, client_buf, retry_stale = (
                        _tls_pump_passthrough(
                            tls_c, tls_u, rest, chunked, clen, out_head,
                            hhost, req_method, req_wants_close,
                            suppress_502_on_stale=using_cached,
                        )
                    )
                except Exception as exc:
                    try:
                        tls_u.close()
                    except Exception:
                        pass
                    if using_cached and attempt == 0:
                        continue
                    log(f"[{hhost}] passthrough failed: {exc}")
                    return

                if retry_stale and attempt == 0:
                    try:
                        tls_u.close()
                    except Exception:
                        pass
                    continue

                if upstream_reusable:
                    cached_u = tls_u
                else:
                    try:
                        tls_u.close()
                    except Exception:
                        pass

                if not keep_alive:
                    return
                break
    finally:
        if cached_u is not None:
            try:
                cached_u.close()
            except Exception:
                pass


def pipe(a, b, idle_timeout=None, stop_event=None):
    """Bidirectional non-blocking relay (supports plain sockets and SSLSockets)."""
    timeout = PASSTHROUGH_IDLE_TIMEOUT if idle_timeout is None else idle_timeout
    a_is_ssl = isinstance(a, ssl.SSLSocket)
    b_is_ssl = isinstance(b, ssl.SSLSocket)
    a.setblocking(False)
    b.setblocking(False)
    sel = selectors.DefaultSelector()
    buf_ab = bytearray()
    buf_ba = bytearray()
    a_eof = False
    b_eof = False
    a_shut_wr = False
    b_shut_wr = False
    a_need_r_for_w = False
    a_need_w_for_r = False
    b_need_r_for_w = False
    b_need_w_for_r = False
    last_active = time.monotonic()

    def _step_read(sock, is_ssl, buf):
        try:
            d = sock.recv(CHUNK)
            if not d:
                return True, False, False
            buf.extend(d)
            return False, True, False
        except ssl.SSLWantReadError:
            return False, False, False
        except ssl.SSLWantWriteError:
            return False, False, True
        except BlockingIOError:
            return False, False, False
        except (ssl.SSLZeroReturnError, OSError):
            return True, False, False

    def _step_write(sock, is_ssl, buf):
        if not buf:
            return False, False, False
        try:
            n = sock.send(buf)
            if n > 0:
                del buf[:n]
                return False, True, False
            return False, False, False
        except ssl.SSLWantWriteError:
            return False, False, False
        except ssl.SSLWantReadError:
            return False, False, True
        except BlockingIOError:
            return False, False, False
        except OSError:
            return True, False, False

    try:
        while True:
            if stop_event is not None and (stop_event.is_set() or (a_eof and not buf_ab)):
                break
            if a_eof and not buf_ab and not b_shut_wr:
                # Never call socket.shutdown on SSLSocket: Python sets _sslobj=None.
                if not b_is_ssl:
                    try:
                        b.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                b_shut_wr = True
            if b_eof and not buf_ba and not a_shut_wr:
                if not a_is_ssl:
                    try:
                        a.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                a_shut_wr = True

            if (a_eof and not buf_ab) and (b_eof and not buf_ba):
                break

            if time.monotonic() - last_active >= timeout:
                break

            progressed = False
            while a_is_ssl and not a_eof and len(buf_ab) < PIPE_BUF_CAP and a.pending() > 0:
                eof, got, need_w = _step_read(a, True, buf_ab)
                a_need_w_for_r = need_w
                if got:
                    progressed = True
                if eof:
                    a_eof = True
                    break
                if not got:
                    break
            while b_is_ssl and not b_eof and len(buf_ba) < PIPE_BUF_CAP and b.pending() > 0:
                eof, got, need_w = _step_read(b, True, buf_ba)
                b_need_w_for_r = need_w
                if got:
                    progressed = True
                if eof:
                    b_eof = True
                    break
                if not got:
                    break
            if progressed:
                last_active = time.monotonic()

            ev_a = 0
            ev_b = 0
            if (not a_eof and len(buf_ab) < PIPE_BUF_CAP and not a_need_w_for_r) or (a_need_r_for_w and buf_ba):
                ev_a |= selectors.EVENT_READ
            if (buf_ba and not a_need_r_for_w) or a_need_w_for_r:
                ev_a |= selectors.EVENT_WRITE
            if (not b_eof and len(buf_ba) < PIPE_BUF_CAP and not b_need_w_for_r) or (b_need_r_for_w and buf_ab):
                ev_b |= selectors.EVENT_READ
            if (buf_ab and not b_need_r_for_w) or b_need_w_for_r:
                ev_b |= selectors.EVENT_WRITE

            if not ev_a and not ev_b:
                break

            if ev_a:
                sel.register(a, ev_a, data="a")
            if ev_b:
                sel.register(b, ev_b, data="b")

            has_pending = (
                (a_is_ssl and not a_eof and not a_need_w_for_r
                 and len(buf_ab) < PIPE_BUF_CAP and a.pending() > 0)
                or (b_is_ssl and not b_eof and not b_need_w_for_r
                    and len(buf_ba) < PIPE_BUF_CAP and b.pending() > 0)
            )
            remaining_idle = max(0.01, timeout - (time.monotonic() - last_active))
            wait = 0.0 if has_pending else remaining_idle
            ready = sel.select(timeout=wait)
            if ev_a:
                sel.unregister(a)
            if ev_b:
                sel.unregister(b)

            if not ready:
                continue

            for key, mask in ready:
                if key.data == "a":
                    if (mask & selectors.EVENT_READ or (a_need_w_for_r and mask & selectors.EVENT_WRITE)) and not a_eof:
                        eof, got, need_w = _step_read(a, a_is_ssl, buf_ab)
                        a_need_w_for_r = need_w
                        if got:
                            last_active = time.monotonic()
                        if eof:
                            a_eof = True
                    if (mask & selectors.EVENT_WRITE or (a_need_r_for_w and mask & selectors.EVENT_READ)) and buf_ba:
                        err, sent_any, need_r = _step_write(a, a_is_ssl, buf_ba)
                        a_need_r_for_w = need_r
                        if sent_any:
                            last_active = time.monotonic()
                        if err:
                            b_eof = True
                            buf_ba.clear()
                else:
                    if (mask & selectors.EVENT_READ or (b_need_w_for_r and mask & selectors.EVENT_WRITE)) and not b_eof:
                        eof, got, need_w = _step_read(b, b_is_ssl, buf_ba)
                        b_need_w_for_r = need_w
                        if got:
                            last_active = time.monotonic()
                        if eof:
                            b_eof = True
                    if (mask & selectors.EVENT_WRITE or (b_need_r_for_w and mask & selectors.EVENT_READ)) and buf_ab:
                        err, sent_any, need_r = _step_write(b, b_is_ssl, buf_ab)
                        b_need_r_for_w = need_r
                        if sent_any:
                            last_active = time.monotonic()
                        if err:
                            a_eof = True
                            buf_ab.clear()
    finally:
        sel.close()


def _handle_plain_http(client, method_b, target_b, proto_b, head_bytes, extra):
    """Forward plain `http://...` proxy requests without silent drop."""
    try:
        parsed = urllib.parse.urlsplit(target_b.decode("latin1"))
    except Exception:
        client.sendall(RESP_BAD_REQUEST)
        return
    if parsed.scheme.lower() != "http" or not parsed.hostname:
        client.sendall(RESP_NOT_ALLOWED)
        return
    hhost = parsed.hostname.rstrip(".").lower()
    hport = parsed.port or 80
    if _is_loopback_target(hhost) and hport == LISTEN_PORT:
        log(f"[loop] rejected plain HTTP self-connect to {hhost}:{hport}")
        try:
            client.sendall(RESP_BAD_GATEWAY)
        except Exception:
            pass
        return
    try:
        parse_framing(head_bytes, is_request=True)
    except ValueError:
        try:
            client.sendall(RESP_BAD_REQUEST)
        except Exception:
            pass
        return

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_hdr = f"[{hhost}]" if ":" in hhost else hhost
    if parsed.port is not None:
        host_hdr = f"{host_hdr}:{hport}"
    raw_lines = head_bytes.split(b"\r\n")
    new_reqline = b" ".join([method_b, path.encode("latin1"), proto_b])
    rebuilt_head = format_upstream_head(
        b"\r\n".join([new_reqline] + raw_lines[1:]))
    if _header_value(rebuilt_head, b"host") is None:
        rebuilt_head = rebuilt_head[:-2] + f"Host: {host_hdr}\r\n\r\n".encode("latin1")

    try:
        up, up_extra = open_upstream_tcp(hhost, hport, budget=CONNECT_TIMEOUT)
    except Exception as exc:
        log(f"[http] {hhost}:{hport} connect failed: {exc}")
        try:
            client.sendall(RESP_BAD_GATEWAY)
        except Exception:
            pass
        return
    try:
        up.sendall(rebuilt_head)
        if extra:
            up.sendall(extra)
        if up_extra:
            client.sendall(up_extra)
        pipe(client, up)
    except Exception:
        pass
    finally:
        try:
            up.close()
        except Exception:
            pass


def handle(client, sem_acquired=False):
    if not sem_acquired and not CONN_SEM.acquire(blocking=False):
        try:
            client.close()
        except Exception:
            pass
        return
    try:
        client.settimeout(CLIENT_IDLE_TIMEOUT)
        req = b""
        while b"\r\n\r\n" not in req and len(req) < MAX_CONNECT_HEADER_BYTES:
            try:
                d = client.recv(4096)
            except Exception:
                break
            if not d:
                break
            req += d
        if not req:
            # Client closed or timed out before speaking (pool pre-connect).
            return
        if b"\r\n\r\n" not in req:
            try:
                client.sendall(RESP_BAD_REQUEST)
            except Exception:
                pass
            return

        head_bytes, extra = req.split(b"\r\n\r\n", 1)
        reqline = head_bytes.split(b"\r\n", 1)[0]
        parts = reqline.split(b" ", 2)
        if len(parts) < 3 or not parts[2].upper().startswith(b"HTTP/"):
            try:
                client.sendall(RESP_BAD_REQUEST)
            except Exception:
                pass
            return

        method_b, target_b, proto_b = parts
        if method_b == b"GET" and target_b == b"/_agy_proxy_health":
            try:
                client.sendall(RESP_HEALTH)
            except Exception:
                pass
            return
        if target_b in (b"/_agy_vpn_status", b"/_agy_vpn_reload"):
            ok, err_resp = _is_valid_control_request(head_bytes, method_b, target_b)
            if not ok:
                try:
                    client.sendall(err_resp)
                except Exception:
                    pass
                return
            _handle_vpn_control(client, target_b)
            return

        if method_b != b"CONNECT":
            if method_b in ALLOWED_METHODS and target_b.lower().startswith(b"http://"):
                _handle_plain_http(
                    client, method_b, target_b, proto_b, head_bytes, extra)
            else:
                try:
                    client.sendall(RESP_NOT_ALLOWED)
                except Exception:
                    pass
            return

        try:
            hhost, hport = parse_connect_target(target_b.decode("latin1"))
        except Exception:
            try:
                client.sendall(RESP_BAD_REQUEST)
            except Exception:
                pass
            return

        if _is_loopback_target(hhost) and hport == LISTEN_PORT:
            log(f"[loop] rejected self-connect to {hhost}:{hport}")
            try:
                client.sendall(RESP_BAD_GATEWAY)
            except Exception:
                pass
            return

        if hhost in INTERCEPT_HOSTS and hport in INTERCEPT_PORTS:
            if extra:
                log(f"[{hhost}] rejected premature bytes before CONNECT 200")
                try:
                    client.sendall(RESP_BAD_REQUEST)
                except Exception:
                    pass
                return
            try:
                lctx = get_leaf_context(hhost)
            except Exception as exc:
                log(f"[{hhost}] cert setup failed: {exc}")
                try:
                    client.sendall(RESP_BAD_GATEWAY)
                except Exception:
                    pass
                return
            try:
                client.sendall(RESP_ESTABLISHED)
                client.settimeout(TLS_HANDSHAKE_TIMEOUT)
                tls_c = lctx.wrap_socket(client, server_side=True)
                tls_c.settimeout(CLIENT_IDLE_TIMEOUT)
            except Exception as exc:
                log(f"[{hhost}] TLS failed: {exc}")
                return
            try:
                relay_pair(tls_c, hhost, hport)
            finally:
                try:
                    tls_c.close()
                except Exception:
                    pass
            return

        # Passthrough: connect upstream BEFORE replying 200 Connection Established.
        try:
            up, up_extra = open_upstream_tcp(hhost, hport, budget=CONNECT_TIMEOUT)
        except Exception as exc:
            log(f"[passthrough] {hhost}:{hport} connect failed: {exc}")
            try:
                client.sendall(RESP_BAD_GATEWAY)
            except Exception:
                pass
            return

        try:
            client.sendall(RESP_ESTABLISHED)
            if extra:
                up.sendall(extra)
            if up_extra:
                client.sendall(up_extra)
            pipe(client, up)
        except Exception:
            pass
        finally:
            try:
                up.close()
            except Exception:
                pass
    finally:
        CONN_SEM.release()
        try:
            client.close()
        except Exception:
            pass


def cleanup_leaves():
    """Delete leaf key/cert files older than a day."""
    now = time.time()
    try:
        for f in os.listdir(LEAF_DIR):
            p = os.path.join(LEAF_DIR, f)
            try:
                if now - os.path.getmtime(p) > 86400:
                    os.remove(p)
            except OSError:
                pass
    except OSError:
        pass


def bind_listener(preferred_port=8899, strict=False):
    """Bind loopback listener on `preferred_port` or first free fallback port."""
    if strict:
        candidates = [preferred_port]
    else:
        candidates = [preferred_port] + [p for p in FALLBACK_PORTS if p != preferred_port]
        for extra in (18899, 28899, 0):
            if extra != preferred_port and extra not in candidates:
                candidates.append(extra)
    last_exc = None
    for port in candidates:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("127.0.0.1", port))
            srv.listen(64)
            actual_port = srv.getsockname()[1] if port == 0 else port
            return srv, actual_port
        except OSError as exc:
            last_exc = exc
            try:
                srv.close()
            except Exception:
                pass
    raise last_exc


def _write_runtime_files(port):
    global _CONTROL_TOKEN
    os.makedirs(BASE, exist_ok=True)
    if not _CONTROL_TOKEN:
        _CONTROL_TOKEN = uuid.uuid4().hex
    for path, val, mode in (
        (PORT_FILE, str(port), None),
        (PID_FILE, str(os.getpid()), None),
        (TOKEN_FILE, _CONTROL_TOKEN, 0o600),
    ):
        tmp = f"{path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(val + "\n")
        if mode is not None and os.name == "posix":
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, path)
        if mode is not None and os.name == "posix":
            try:
                os.chmod(path, mode)
            except OSError:
                pass


def _cleanup_runtime_files():
    try:
        with open(PID_FILE, encoding="utf-8") as f:
            owner_pid = f.read().strip()
    except OSError:
        return
    if owner_pid != str(os.getpid()):
        return
    for path in (PORT_FILE, PID_FILE, TOKEN_FILE):
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass


def _is_valid_control_request(head_bytes, method_b, target_b):
    """Reject cross-origin / DNS-rebinding / unauthenticated control calls."""
    if target_b == b"/_agy_vpn_reload" and method_b != b"POST":
        return False, RESP_NOT_ALLOWED
    if target_b == b"/_agy_vpn_status" and method_b not in (b"GET", b"POST"):
        return False, RESP_NOT_ALLOWED

    host_val = (_header_value(head_bytes, b"host") or b"").decode("latin1", "replace")
    host_only = host_val.split(":", 1)[0].strip("[]").lower()
    if host_only not in ("127.0.0.1", "localhost", "::1"):
        return False, RESP_BAD_REQUEST

    if _CONTROL_TOKEN:
        tok = (_header_value(head_bytes, b"x-agy-token") or b"").decode("ascii", "replace")
        if tok != _CONTROL_TOKEN:
            return False, (
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
    return True, None


def _install_exception_hooks():
    def _sys_hook(exc_type, exc_val, exc_tb):
        log(f"[fatal] {exc_type.__name__}: {exc_val}")
        sys.__excepthook__(exc_type, exc_val, exc_tb)

    def _thread_hook(args):
        log(f"[thread-error] {args.exc_type.__name__}: {args.exc_value}")

    sys.excepthook = _sys_hook
    threading.excepthook = _thread_hook


def serve_forever(srv, stop_event=None):
    """Accept client connections, surviving transient errors and respecting CONN_SEM."""
    if stop_event is not None:
        srv.settimeout(0.5)
    while stop_event is None or not stop_event.is_set():
        try:
            c, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError as exc:
            if stop_event is not None and stop_event.is_set():
                break
            log(f"[accept] {exc}")
            time.sleep(0.05)
            continue
        if not CONN_SEM.acquire(blocking=False):
            try:
                c.close()
            except Exception:
                pass
            continue
        try:
            threading.Thread(target=handle, args=(c, True), daemon=True).start()
        except Exception:
            CONN_SEM.release()
            try:
                c.close()
            except Exception:
                pass


def _set_runtime_upstream(proxy_url):
    """Atomically switch active UPSTREAM_PROXY (called by VPN supervisor)."""
    global UPSTREAM_PROXY
    if not proxy_url:
        with _UPSTREAM_LOCK:
            UPSTREAM_PROXY = None
        return
    up = parse_upstream(proxy_url)
    validate_upstream_not_self(up, LISTEN_PORT)
    with _UPSTREAM_LOCK:
        UPSTREAM_PROXY = up


def _handle_vpn_control(client, target_b):
    """Respond to local loopback /_agy_vpn_status and /_agy_vpn_reload requests."""
    sup = VPN_SUPERVISOR
    if sup is None:
        up = _get_runtime_upstream()
        payload = {
            "ok": True,
            "supported": False,
            "mode": "manual" if up else "direct",
            "upstream": up.display() if up else "",
        }
    elif target_b == b"/_agy_vpn_reload":
        payload = sup.reload()
    else:
        payload = sup.status()
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    resp = (
        f"HTTP/1.1 200 OK\r\n"
        f"X-Agy-Proxy: 1\r\n"
        f"Content-Type: application/json; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + body
    try:
        client.sendall(resp)
    except Exception:
        pass


_INSTANCE_LOCK_FH = None


def _acquire_instance_lock(timeout=2.5):
    """Ensure only one non-strict agy-proxy instance manages a given BASE directory."""
    global _INSTANCE_LOCK_FH
    os.makedirs(BASE, exist_ok=True)
    lock_path = os.path.join(BASE, "proxy.lock")
    fh = open(lock_path, "a+b")
    deadline = time.monotonic() + timeout
    while True:
        try:
            if sys.platform == "win32":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            _INSTANCE_LOCK_FH = fh
            return True
        except OSError:
            if time.monotonic() >= deadline:
                try:
                    fh.close()
                except Exception:
                    pass
                return False
            time.sleep(0.1)


def main():
    global LISTEN_PORT, UPSTREAM_PROXY, VPN_SUPERVISOR
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--strict-port", action="store_true")
    ap.add_argument("--upstream", default=os.environ.get("AGY_UPSTREAM_PROXY", ""))
    args = ap.parse_args()

    _install_exception_hooks()
    if args.upstream:
        UPSTREAM_PROXY = parse_upstream(args.upstream)

    if not args.strict_port and not _acquire_instance_lock(timeout=2.5):
        log("another agy-proxy instance is already active for this config dir; exiting")
        return

    ensure_ca()
    cleanup_leaves()
    srv, actual_port = bind_listener(args.port, strict=args.strict_port)
    try:
        validate_upstream_not_self(UPSTREAM_PROXY, actual_port)
    except ValueError as exc:
        srv.close()
        raise SystemExit(f"agy-proxy: {exc}")
    LISTEN_PORT = actual_port
    if actual_port != args.port:
        log(f"port {args.port} busy; bound fallback port {actual_port}")
    _write_runtime_files(actual_port)
    atexit.register(_cleanup_runtime_files)

    if not args.upstream:
        try:
            here = os.path.dirname(os.path.abspath(__file__))
            if here not in sys.path:
                sys.path.insert(0, here)
            import agy_vpn
            VPN_SUPERVISOR = agy_vpn.VpnSupervisor(
                pdir=BASE,
                listen_port=LISTEN_PORT,
                set_upstream_cb=_set_runtime_upstream,
                log_cb=log,
            )
            VPN_SUPERVISOR.start(initial_wait=3.0)
            atexit.register(VPN_SUPERVISOR.stop)
        except ImportError:
            pass
        except Exception as exc:
            log(f"[vpn] failed to initialize built-in VPN supervisor: {exc}")

    def _handle_sig(_signum, _frame):
        if VPN_SUPERVISOR is not None:
            try:
                VPN_SUPERVISOR.stop()
            except Exception:
                pass
        _cleanup_runtime_files()
        raise SystemExit(0)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_sig)
        except Exception:
            pass

    up_msg = f", upstream={UPSTREAM_PROXY.display()}" if UPSTREAM_PROXY else ""
    msg = (f"agy-proxy listening on 127.0.0.1:{LISTEN_PORT} "
           f"(CA: {CA_BUNDLE}, upstream idle timeout: {UPSTREAM_IDLE_TIMEOUT}s{up_msg})")
    log(msg)
    print(msg, flush=True)

    serve_forever(srv)


if __name__ == "__main__":
    main()
