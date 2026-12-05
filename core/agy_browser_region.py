#!/usr/bin/env python3
"""
Isolated Chromium CDP region checker for Gemini and Google AI Studio.

Google decides region availability per signed-in account only after the web app
finishes loading and executes internal RPCs:
- AI Studio: redirects blocked exits to `/docs/available-regions`.
- Gemini: renders `"Gemini isn't currently supported in your country"`.

Uses only the Python standard library (including a minimal RFC 6455 client
over loopback TCP for Chrome DevTools Protocol) and keeps session cookies in
memory only inside an isolated browser profile under the agy-proxy config dir.
"""
import base64
import hashlib
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

STUDIO_URL = "https://aistudio.google.com/prompts/new_chat"
GEMINI_URL = "https://gemini.google.com/app"

SETTLE_AFTER_LOAD = 10.0
SIGNIN_SETTLE = 8.0
MAX_WAIT = 50.0


class BrowserRegionError(Exception):
    """Raised when browser discovery, launch, or CDP communication fails."""


def _proxy_dir(pdir=None):
    if pdir:
        return os.path.abspath(pdir)
    return os.path.abspath(
        os.environ.get("AGY_PROXY_DIR") or os.path.expanduser("~/.config/agy-proxy")
    )


def _subprocess_flags():
    if sys.platform == "win32" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def _is_snap_browser(exe):
    return sys.platform.startswith("linux") and (exe or "").startswith("/snap/")


def profile_dir(pdir=None):
    """Return the isolated browser user-data-dir (never touches user's main browser)."""
    try:
        exe = find_browser()
    except BrowserRegionError:
        exe = ""
    if _is_snap_browser(exe):
        snap_name = os.path.basename(exe)
        return os.path.join(
            os.path.expanduser("~"), "snap", snap_name, "common", "agy-proxy", "browser-profile"
        )
    return os.path.join(_proxy_dir(pdir), "browser-profile")


def _record_path(pdir=None):
    return os.path.join(os.path.dirname(profile_dir(pdir)), "browser.json")


def has_browser_session(pdir=None):
    """Return True if an isolated browser profile directory exists on disk."""
    return os.path.isdir(profile_dir(pdir))


# ---------------------------------------------------------------------------
# Cross-platform Chromium Browser Discovery
# ---------------------------------------------------------------------------

_MAC_APPS = (
    "Google Chrome",
    "Microsoft Edge",
    "Brave Browser",
    "Chromium",
    "Vivaldi",
    "Arc",
    "Google Chrome Beta",
    "Google Chrome Canary",
    "Opera",
)

_MAC_BUNDLE_IDS = {
    "com.google.Chrome": "Google Chrome",
    "com.microsoft.edgemac": "Microsoft Edge",
    "com.brave.Browser": "Brave Browser",
    "org.chromium.Chromium": "Chromium",
    "com.vivaldi.Vivaldi": "Vivaldi",
    "company.thebrowser.Browser": "Arc",
}


def browser_candidates(platform_name=None, env=None, home=None, which_fn=None):
    """Return ordered list of candidate Chromium executable paths."""
    plat = platform_name or sys.platform
    env = env if env is not None else os.environ
    home = home or os.path.expanduser("~")
    which_fn = which_fn or shutil.which

    cands = []
    for key in ("GCC_BROWSER", "CHROME_BIN", "CHROME_PATH"):
        val = (env.get(key) or "").strip()
        if val:
            cands.append(val)

    if plat == "win32":
        rel_paths = (
            ("Google", "Chrome", "Application", "chrome.exe"),
            ("Microsoft", "Edge", "Application", "msedge.exe"),
            ("BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
            ("Chromium", "Application", "chrome.exe"),
            ("Vivaldi", "Application", "vivaldi.exe"),
            ("Opera", "opera.exe"),
            ("Programs", "Opera", "opera.exe"),
            ("Yandex", "YandexBrowser", "Application", "browser.exe"),
        )
        for root_key in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"):
            root = env.get(root_key)
            if root:
                for rel in rel_paths:
                    cands.append(os.path.join(root, *rel))
    elif plat == "darwin":
        for base_dir in ("/Applications", os.path.join(home, "Applications")):
            for app in _MAC_APPS:
                cands.append(os.path.join(base_dir, f"{app}.app", "Contents", "MacOS", app))
    else:
        names = (
            "google-chrome", "google-chrome-stable", "google-chrome-beta",
            "chromium", "chromium-browser",
            "microsoft-edge", "microsoft-edge-stable",
            "brave-browser", "brave-browser-stable", "brave",
            "vivaldi", "vivaldi-stable", "opera", "chrome", "msedge",
        )
        for n in names:
            p = which_fn(n)
            if p:
                cands.append(p)
        for d in ("/usr/bin", "/usr/local/bin", "/snap/bin", os.path.join(home, ".local", "bin")):
            for n in names:
                cands.append(os.path.join(d, n))
        cands.extend([
            "/opt/google/chrome/chrome",
            "/opt/google/chrome/google-chrome",
            "/opt/brave.com/brave/brave",
            "/opt/brave.com/brave/brave-browser",
            "/opt/microsoft/msedge/msedge",
            "/opt/microsoft/msedge/microsoft-edge",
            "/opt/vivaldi/vivaldi",
            "/opt/opera/opera",
            "/usr/lib/chromium/chromium",
            "/usr/lib/chromium-browser/chromium-browser",
            "/usr/lib64/chromium-browser/chromium-browser",
        ])
    return cands


def _system_browsers():
    """Query OS registry (Windows) or Spotlight (macOS) for non-standard installs."""
    out = []
    if sys.platform == "darwin":
        for bid, exe_name in _MAC_BUNDLE_IDS.items():
            try:
                res = subprocess.run(
                    ["mdfind", f"kMDItemCFBundleIdentifier == '{bid}'"],
                    capture_output=True, text=True, timeout=2.5,
                )
                for line in (res.stdout or "").splitlines():
                    p = line.strip()
                    if p:
                        out.append(os.path.join(p, "Contents", "MacOS", exe_name))
            except Exception:
                pass
    elif sys.platform == "win32":
        try:
            import winreg
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                for exe in ("chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe"):
                    subkey = rf"Software\Microsoft\Windows\CurrentVersion\App Paths\{exe}"
                    try:
                        with winreg.OpenKey(hive, subkey) as k:
                            val, _ = winreg.QueryValueEx(k, None)
                            if val:
                                out.append(val.strip().strip('"'))
                    except OSError:
                        pass
        except Exception:
            pass
    return out


def find_browser():
    """Return path to a usable Chromium-based browser or raise BrowserRegionError."""
    for p in browser_candidates():
        if os.path.isfile(p):
            return p
    for p in _system_browsers():
        if os.path.isfile(p):
            return p
    raise BrowserRegionError(
        "No Chromium browser (Chrome / Edge / Brave) found. "
        "Install one or set CHROME_BIN / GCC_BROWSER to its executable."
    )


def has_browser():
    try:
        find_browser()
        return True
    except BrowserRegionError:
        return False


# ---------------------------------------------------------------------------
# Minimal Pure-Python RFC 6455 WebSocket Client (loopback CDP only)
# ---------------------------------------------------------------------------

class _CDPWebSocket:
    """Minimal synchronous RFC 6455 WebSocket client for loopback CDP URLs."""

    def __init__(self, ws_url, timeout=10.0):
        u = urllib.parse.urlsplit(ws_url)
        if u.scheme != "ws" or not u.hostname:
            raise BrowserRegionError(f"Unsupported CDP WebSocket URL: {ws_url!r}")
        host = u.hostname
        port = u.port or 80
        path = u.path or "/"
        if u.query:
            path = f"{path}?{u.query}"

        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)

        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        if b"\r\n\r\n" not in buf:
            sock.close()
            raise BrowserRegionError("WebSocket handshake failed: incomplete headers")
        head, leftover = buf.split(b"\r\n\r\n", 1)
        status_line = head.split(b"\r\n", 1)[0]
        if b" 101 " not in status_line:
            sock.close()
            raise BrowserRegionError(f"WebSocket handshake rejected: {status_line!r}")

        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        accept_ok = False
        for line in head.split(b"\r\n")[1:]:
            k, _, v = line.partition(b":")
            if k.strip().lower() == b"sec-websocket-accept" and v.strip().decode("ascii", "replace") == expected_accept:
                accept_ok = True
                break
        if not accept_ok:
            sock.close()
            raise BrowserRegionError("WebSocket handshake invalid Sec-WebSocket-Accept")

        self._sock = sock
        self._buf = bytearray(leftover)
        self._closed = False
        self._lock = threading.Lock()

    def settimeout(self, timeout):
        self._sock.settimeout(timeout)

    def _send_frame(self, opcode, payload_bytes):
        mask_key = os.urandom(4)
        length = len(payload_bytes)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload_bytes))
        with self._lock:
            self._sock.sendall(bytes(header) + masked)

    def send_json(self, obj):
        data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self._send_frame(0x1, data)

    def _ensure_bytes(self, n):
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise EOFError("WebSocket closed")
            self._buf.extend(chunk)

    def recv_json(self):
        chunks = []
        while True:
            self._ensure_bytes(2)
            b1, b2 = self._buf[0], self._buf[1]
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            offset = 2
            if length == 126:
                self._ensure_bytes(4)
                length = struct.unpack("!H", self._buf[2:4])[0]
                offset = 4
            elif length == 127:
                self._ensure_bytes(10)
                length = struct.unpack("!Q", self._buf[2:10])[0]
                offset = 10
            mask_len = 4 if masked else 0
            total = offset + mask_len + length
            self._ensure_bytes(total)

            mask_key = bytes(self._buf[offset:offset + 4]) if masked else None
            payload = bytes(self._buf[offset + mask_len:total])
            del self._buf[:total]

            if mask_key:
                payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

            if opcode == 0x8:  # Close
                raise EOFError("WebSocket close frame")
            if opcode == 0x9:  # Ping -> Pong
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode in (0x1, 0x2, 0x0):
                chunks.append(payload)
                if fin:
                    return json.loads(b"".join(chunks).decode("utf-8", "replace"))

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self._send_frame(0x8, b"")
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Cookie & Verdict Helpers
# ---------------------------------------------------------------------------

def has_auth_cookies(cookies):
    """Return True if Google auth cookies (SID + SAPISID) are present."""
    names = {c.get("name", "") for c in (cookies or [])}
    has_sapisid = bool(names & {"SAPISID", "__Secure-3PAPISID"})
    has_sid = bool(names & {"SID", "__Secure-3PSID"})
    return has_sapisid and has_sid


def cookie_params(cookies):
    """Sanitize raw CDP cookies for Storage.setCookies (drop partitioned & unsupported keys)."""
    keep = {
        "name", "value", "domain", "path", "secure", "httpOnly",
        "sameSite", "expires", "priority", "sourceScheme", "sourcePort",
    }
    out = []
    for c in cookies or []:
        if "partitionKey" in c:
            continue
        item = {k: v for k, v in c.items() if k in keep}
        exp = item.get("expires")
        if isinstance(exp, (int, float)) and exp <= 0:
            item.pop("expires", None)
        out.append(item)
    return out


def studio_verdict(href, text):
    """Classify AI Studio page state -> (verdict, loaded)."""
    href = href or ""
    text = text or ""
    if "available-region" in href:
        return "blocked", True
    if "accounts.google.com" in href or "/welcome" in href:
        return "signin", True
    return "", ("Playground" in text)


def gemini_verdict(href, text):
    """Classify Gemini Web page state -> (verdict, loaded)."""
    href = href or ""
    text = text or ""
    if "currently supported in your country" in text.lower():
        return "blocked", True
    if "accounts.google.com" in href:
        return "signin", True
    return "", ("gemini.google.com/app" in href and "Gemini" in text)


class PersistTimer:
    """Tracks whether a condition holds continuously for `duration` seconds."""

    def __init__(self):
        self._since = None

    def holds(self, cond, duration, now=None):
        now = time.monotonic() if now is None else now
        if not cond:
            self._since = None
            return False
        if self._since is None:
            self._since = now
        return (now - self._since) >= duration


def verdict_of(need, studio="", gemini="", antigravity=""):
    """Combine checked products according to `need` (all|both|studio|gemini|antigravity)."""
    need = (need or "all").lower()
    if need == "studio":
        vals = [studio]
    elif need == "gemini":
        vals = [gemini]
    elif need == "antigravity":
        vals = [antigravity]
    elif need == "both":
        vals = [studio, gemini]
    else:  # "all"
        vals = [studio, gemini, antigravity]

    for v in vals:
        if v == "blocked":
            return "blocked"
    if all(v == "ok" for v in vals):
        return "ok"
    return "error"


# ---------------------------------------------------------------------------
# Chromium CDP Process Lifecycle & Region Probe
# ---------------------------------------------------------------------------

def _direct_http_get_json(url, timeout=3.0):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _close_stale_browser(pdir=None):
    rec = _record_path(pdir)
    if not os.path.isfile(rec):
        return
    try:
        with open(rec, encoding="utf-8") as f:
            data = json.load(f)
        port = int(data.get("port") or 0)
    except Exception:
        return
    if not port:
        return
    ver_url = f"http://127.0.0.1:{port}/json/version"
    try:
        info = _direct_http_get_json(ver_url, timeout=2.0)
        ws_url = info.get("webSocketDebuggerUrl") or ""
        if not ws_url:
            return
        ws = _CDPWebSocket(ws_url, timeout=3.0)
        try:
            ws.send_json({"id": 1, "method": "Browser.close"})
        finally:
            ws.close()
    except Exception:
        return

    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        try:
            _direct_http_get_json(ver_url, timeout=1.0)
            time.sleep(0.25)
        except Exception:
            time.sleep(0.6)
            return


class BrowserSession:
    """Managed Chromium instance driven via CDP."""

    def __init__(self, headless=True, url="about:blank", pdir=None, extra_args=()):
        self.pdir = pdir
        self.headless = headless
        self.url = url
        self.extra_args = list(extra_args)
        self.proc = None
        self.port = None
        self.ws = None
        self._msg_id = 0
        self._lock = threading.Lock()

    def start(self):
        exe = find_browser()
        if not self.headless and sys.platform.startswith("linux"):
            if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
                raise BrowserRegionError(
                    "No graphical display (DISPLAY/WAYLAND_DISPLAY empty); sign in on a desktop."
                )

        prof = profile_dir(self.pdir)
        os.makedirs(os.path.dirname(prof), exist_ok=True)
        os.makedirs(prof, exist_ok=True)
        _close_stale_browser(self.pdir)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]

        args = [
            exe,
            f"--user-data-dir={prof}",
            f"--remote-debugging-port={self.port}",
            "--lang=en-US",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-sync",
            "--mute-audio",
        ]
        if self.headless:
            args.append("--headless=new")
        if sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
            args.append("--no-sandbox")
        args.extend(self.extra_args)
        args.append(self.url)

        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            **_subprocess_flags(),
        )
        try:
            with open(_record_path(self.pdir), "w", encoding="utf-8") as f:
                json.dump({"pid": self.proc.pid, "port": self.port}, f)
        except OSError:
            pass

        ver_url = f"http://127.0.0.1:{self.port}/json/version"
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise BrowserRegionError(
                    "Browser exited immediately; another browser window may already hold this profile."
                )
            try:
                info = _direct_http_get_json(ver_url, timeout=1.5)
                ws_url = info.get("webSocketDebuggerUrl")
                if ws_url:
                    self.ws = _CDPWebSocket(ws_url, timeout=10.0)
                    return self
            except Exception:
                pass
            time.sleep(0.25)

        self.close()
        raise BrowserRegionError("Timed out waiting for browser DevTools endpoint.")

    def call(self, method, params=None):
        with self._lock:
            self._msg_id += 1
            cid = self._msg_id
            self.ws.send_json({"id": cid, "method": method, "params": params or {}})
            while True:
                msg = self.ws.recv_json()
                if msg.get("id") == cid:
                    err = msg.get("error")
                    if err:
                        raise BrowserRegionError(err.get("message") or str(err))
                    return msg.get("result") or {}

    def get_cookies(self):
        res = self.call("Storage.getCookies", {})
        return res.get("cookies") or []

    def check_region(self, socks_port_or_proxy_url, cookies, stop_event=None, max_wait=MAX_WAIT):
        """Open AI Studio and Gemini through a local proxy (`socks5://` or `http://`) and read verdicts."""
        if isinstance(socks_port_or_proxy_url, int):
            proxy_server = f"socks5://127.0.0.1:{socks_port_or_proxy_url}"
        else:
            proxy_server = str(socks_port_or_proxy_url)
            if "://" not in proxy_server:
                proxy_server = f"socks5://127.0.0.1:{proxy_server}"
        ctx_res = self.call(
            "Target.createBrowserContext",
            {"proxyServer": proxy_server, "disposeOnDetach": True},
        )
        ctx_id = ctx_res.get("browserContextId")
        if not ctx_id:
            raise BrowserRegionError("Failed to create isolated BrowserContext")

        studio_ws = None
        gemini_ws = None
        try:
            self.call(
                "Storage.setCookies",
                {"cookies": cookie_params(cookies), "browserContextId": ctx_id},
            )
            studio_ws, studio_id = self._open_tab(ctx_id, STUDIO_URL), 0
            gemini_ws, gemini_id = self._open_tab(ctx_id, GEMINI_URL), 0

            studio_res = ""
            gemini_res = ""
            studio_loaded = None
            gemini_loaded = None
            studio_sign = PersistTimer()
            gemini_sign = PersistTimer()

            deadline = time.monotonic() + max_wait
            while time.monotonic() < deadline and (not studio_res or not gemini_res):
                if stop_event and stop_event.is_set():
                    raise BrowserRegionError("canceled")
                time.sleep(1.0)
                now = time.monotonic()

                if not studio_res:
                    studio_id += 1
                    href, text = self._eval_page(studio_ws, studio_id)
                    v, loaded = studio_verdict(href, text)
                    if v == "signin" and not studio_sign.holds(True, SIGNIN_SETTLE, now):
                        v = ""
                    elif v != "signin":
                        studio_sign.holds(False, SIGNIN_SETTLE, now)
                    if loaded and studio_loaded is None:
                        studio_loaded = now
                    if not v and studio_loaded is not None and (now - studio_loaded) >= SETTLE_AFTER_LOAD:
                        v = "ok"
                    studio_res = v

                if not gemini_res:
                    gemini_id += 1
                    href, text = self._eval_page(gemini_ws, gemini_id)
                    v, loaded = gemini_verdict(href, text)
                    if v == "signin" and not gemini_sign.holds(True, SIGNIN_SETTLE, now):
                        v = ""
                    elif v != "signin":
                        gemini_sign.holds(False, SIGNIN_SETTLE, now)
                    if loaded and gemini_loaded is None:
                        gemini_loaded = now
                    if not v and gemini_loaded is not None and (now - gemini_loaded) >= SETTLE_AFTER_LOAD:
                        v = "ok"
                    gemini_res = v

            return {
                "studio": studio_res or "error",
                "gemini": gemini_res or "error",
            }
        finally:
            for ws in (studio_ws, gemini_ws):
                if ws is not None:
                    ws.close()
            try:
                self.call("Target.disposeBrowserContext", {"browserContextId": ctx_id})
            except Exception:
                pass

    def _open_tab(self, ctx_id, url):
        res = self.call("Target.createTarget", {"url": url, "browserContextId": ctx_id})
        tid = res.get("targetId")
        if not tid:
            raise BrowserRegionError("Target.createTarget returned no targetId")
        return _CDPWebSocket(f"ws://127.0.0.1:{self.port}/devtools/page/{tid}", timeout=8.0)

    @staticmethod
    def _eval_page(page_ws, req_id=1):
        try:
            page_ws.send_json({
                "id": req_id,
                "method": "Runtime.evaluate",
                "params": {
                    "returnByValue": True,
                    "expression": "JSON.stringify([location.href,(document.body?document.body.innerText:'').slice(0,800)])",
                },
            })
            while True:
                msg = page_ws.recv_json()
                if msg.get("id") == req_id:
                    val = (((msg.get("result") or {}).get("result") or {}).get("value")) or ""
                    arr = json.loads(val)
                    if isinstance(arr, list) and len(arr) == 2:
                        return str(arr[0]), str(arr[1])
                    return "", ""
        except Exception:
            return "", ""

    def close(self):
        if self.ws is not None:
            try:
                self.call("Browser.close", {})
            except Exception:
                pass
            self.ws.close()
            self.ws = None
        if self.proc is not None:
            try:
                self.proc.wait(timeout=15.0)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=3.0)
                except Exception:
                    pass
            self.proc = None
        try:
            os.remove(_record_path(self.pdir))
        except OSError:
            pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.close()


def browser_login(pdir=None, timeout=600.0):
    """Open isolated Chromium window for Google sign-in and wait until auth cookies settle."""
    url = "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Faistudio.google.com%2F"
    with BrowserSession(headless=False, url=url, pdir=pdir) as br:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if br.proc.poll() is not None:
                raise BrowserRegionError("Browser window was closed before sign-in completed.")
            cookies = br.get_cookies()
            if has_auth_cookies(cookies):
                time.sleep(2.0)
                try:
                    cookies = br.get_cookies()
                except Exception:
                    pass
                return cookies
            time.sleep(2.0)
    raise BrowserRegionError("Google sign-in timed out.")


def restore_browser_cookies(pdir=None):
    """Load cookies silently from the isolated headless browser profile."""
    if not has_browser_session(pdir):
        raise BrowserRegionError("Not signed in yet. Run browser-login first.")
    with BrowserSession(headless=True, url="about:blank", pdir=pdir) as br:
        cookies = br.get_cookies()
        if not has_auth_cookies(cookies):
            raise BrowserRegionError("Saved Google browser session expired; run browser-login again.")
        return cookies


def browser_logout(pdir=None):
    """Delete the isolated browser profile directory."""
    prof = profile_dir(pdir)
    if os.path.isdir(prof):
        shutil.rmtree(prof, ignore_errors=True)
    rec = _record_path(pdir)
    if os.path.isfile(rec):
        try:
            os.remove(rec)
        except OSError:
            pass
