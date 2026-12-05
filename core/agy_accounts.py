#!/usr/bin/env python3
"""
Safe, manual, cross-platform Account Switcher for AgyConnect.

Design invariants (zero ban risk / ToS-safe):
- Strictly manual, user-initiated switching between accounts you own.
- No automatic HTTP 429 rotation, no quota pooling, no background polling,
  no multi-account parallelism, and no automated browser/OAuth scraping.
- Zero network calls during list/save/switch: identity (email) and token
  fingerprints are decoded locally from stored OAuth payloads / JWT id_token.
- Atomic lock + clean Antigravity quit before touching credentials + post-write
  verification + automatic rollback on any mismatch or failure.
"""
import base64
import contextlib
import ctypes
import datetime
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time

try:
    import agy_launcher
except ImportError:  # pragma: no cover
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import agy_launcher


KEYRING_SERVICE = "gemini"
KEYRING_ACCOUNT = "antigravity"
WIN_KEYRING_TARGET = "gemini:antigravity"
GO_KEYRING_PREFIX = "go-keyring-base64:"

EMAIL_RE = re.compile(r"^[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]+$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

DB_AUTH_KEYS = (
    "antigravityUnifiedStateSync.oauthToken",
    "antigravityUnifiedStateSync.userStatus",
    "antigravityUnifiedStateSync.modelCredits",
    "antigravityAuthStatus",
    "google.google-antigravity",
)
DB_SESSION_KEYS = DB_AUTH_KEYS
APP_STORAGE_KEYS = (
    "agy.onboarding.lastLoginUsername",
    "agy.onboarding.lastLoginIsGcpTos",
)

LOCK_STALE_SECONDS = 25.0
PENDING_ADD_STALE_SECONDS = 900.0
SCHEMA_VERSION = 1


class AccountSwitcherError(Exception):
    """Raised on recoverable account switcher failures (includes rollback info)."""


def _home_dir():
    return os.path.abspath(os.environ.get("AGY_HOME") or os.path.expanduser("~"))


def _proxy_dir():
    return os.path.abspath(
        os.environ.get("AGY_PROXY_DIR") or os.path.join(_home_dir(), ".config", "agy-proxy")
    )


def accounts_dir(pdir=None):
    explicit = os.environ.get("AGY_ACCOUNTS_DIR")
    if explicit:
        return os.path.abspath(explicit)
    return os.path.join(pdir or _proxy_dir(), "accounts")


def _ensure_secure_dir(path):
    os.makedirs(path, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def _write_secure_text(path, content):
    parent = os.path.dirname(path)
    _ensure_secure_dir(parent)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
    if os.name == "posix":
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    os.replace(tmp, path)
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _utc_now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_valid_email(value):
    return bool(value and isinstance(value, str) and EMAIL_RE.match(value.strip()))


def normalize_email(value):
    return value.strip().lower() if is_valid_email(value) else ""


def sanitize_profile_name(raw):
    """Normalize a user-supplied or email-derived profile name."""
    text = (raw or "").strip()
    if "@" in text and not SAFE_NAME_RE.match(text):
        text = text.split("@", 1)[0]
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip(".-")
    if not cleaned:
        return ""
    if not cleaned[0].isalnum():
        cleaned = "acc-" + cleaned
    return cleaned[:64]


def validate_profile_name(name):
    if not name or not SAFE_NAME_RE.match(name) or name in (".", ".."):
        raise AccountSwitcherError(
            "Invalid profile name. Use 1-64 letters, digits, '.', '_' or '-'."
        )
    return name


def _decode_jwt_payload(jwt_str):
    if not jwt_str or not isinstance(jwt_str, str):
        return None
    parts = jwt_str.strip().split(".")
    if len(parts) < 2:
        return None
    try:
        seg = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
        decoded = base64.urlsafe_b64decode(seg.encode("ascii")).decode("utf-8")
        obj = json.loads(decoded)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def decode_token_payload(raw_text):
    """Decode raw OAuth token blob (plain JSON, base64 JSON, or go-keyring-base64)."""
    if not raw_text or not isinstance(raw_text, str):
        return None
    s = raw_text.strip()
    if not s:
        return None
    if s.startswith(GO_KEYRING_PREFIX):
        b64 = s[len(GO_KEYRING_PREFIX):].strip()
        try:
            decoded = base64.b64decode(b64.encode("ascii")).decode("utf-8")
            obj = json.loads(decoded)
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None
    try:
        padded = s + "=" * ((4 - len(s) % 4) % 4)
        decoded = base64.b64decode(padded.encode("ascii")).decode("utf-8")
        obj = json.loads(decoded)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _iter_token_dicts(payload):
    """Yield top-level payload dict followed by nested token dicts (e.g. `token`)."""
    if not isinstance(payload, dict):
        return
    yield payload
    for nested_key in ("token", "credentials", "oauth", "auth"):
        sub = payload.get(nested_key)
        if isinstance(sub, dict):
            yield sub


def extract_email(raw_text):
    """Extract account email locally from token payload or JWT id_token."""
    payload = decode_token_payload(raw_text)
    if isinstance(payload, dict):
        for d in _iter_token_dicts(payload):
            for key in ("id_token_email", "email", "user_email", "account_email", "username"):
                em = normalize_email(d.get(key))
                if em:
                    return em
            for jwt_key in ("id_token", "idToken"):
                claims = _decode_jwt_payload(d.get(jwt_key))
                if claims:
                    em = normalize_email(claims.get("email"))
                    if em:
                        return em
    return ""


def token_fingerprint(raw_text):
    """Return full SHA-256 hex digest of refresh_token (preferred) or access_token/raw."""
    if not raw_text or not isinstance(raw_text, str):
        return ""
    payload = decode_token_payload(raw_text)
    secret = ""
    if isinstance(payload, dict):
        dicts = list(_iter_token_dicts(payload))
        for key in ("refresh_token", "refreshToken", "access_token", "accessToken"):
            for d in dicts:
                val = d.get(key)
                if isinstance(val, str) and val.strip():
                    secret = val.strip()
                    break
            if secret:
                break
    if not secret:
        secret = raw_text.strip()
    if not secret:
        return ""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _has_usable_token(raw_text):
    if not raw_text or not isinstance(raw_text, str) or not raw_text.strip():
        return False
    payload = decode_token_payload(raw_text)
    if isinstance(payload, dict):
        for d in _iter_token_dicts(payload):
            for k in ("refresh_token", "refreshToken", "access_token", "accessToken", "id_token", "idToken"):
                v = d.get(k)
                if isinstance(v, str) and v.strip():
                    return True
    return len(raw_text.strip()) >= 16


# ---------------------------------------------------------------------------
# Cross-platform Keyring Backend
# ---------------------------------------------------------------------------

def _win_advapi32():
    if sys.platform != "win32":
        return None, None
    import ctypes.wintypes as wt

    class _CREDENTIAL(ctypes.Structure):
        _fields_ = [
            ("Flags", wt.DWORD),
            ("Type", wt.DWORD),
            ("TargetName", wt.LPWSTR),
            ("Comment", wt.LPWSTR),
            ("LastWritten", wt.FILETIME),
            ("CredentialBlobSize", wt.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wt.DWORD),
            ("AttributeCount", wt.DWORD),
            ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wt.LPWSTR),
            ("UserName", wt.LPWSTR),
        ]

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.CredReadW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.POINTER(ctypes.POINTER(_CREDENTIAL))]
    advapi32.CredReadW.restype = wt.BOOL
    advapi32.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIAL), wt.DWORD]
    advapi32.CredWriteW.restype = wt.BOOL
    advapi32.CredDeleteW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD]
    advapi32.CredDeleteW.restype = wt.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]
    advapi32.CredFree.restype = None
    return advapi32, _CREDENTIAL


class KeyringBackend:
    """Cross-platform OS credential store for Antigravity (`gemini:antigravity`)."""

    def __init__(self, platform_name=None):
        self.platform = platform_name or sys.platform

    def kind(self):
        if self.platform == "darwin":
            return "macos-keychain"
        if self.platform == "win32":
            return "windows-credential-manager"
        return "secret-service"

    def available(self):
        if self.platform == "darwin":
            return os.path.isfile("/usr/bin/security") or bool(shutil.which("security"))
        if self.platform == "win32":
            return sys.platform == "win32"
        return bool(shutil.which("secret-tool")) and bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS"))

    def read(self):
        if not self.available():
            return None
        if self.platform == "darwin":
            sec = "/usr/bin/security" if os.path.isfile("/usr/bin/security") else shutil.which("security")
            res = subprocess.run(
                [sec, "find-generic-password", "-s", KEYRING_SERVICE, "-a", KEYRING_ACCOUNT, "-w"],
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                return None
            val = (res.stdout or "").strip()
            return val or None

        if self.platform == "win32":
            advapi32, cred_cls = _win_advapi32()
            if advapi32 is None:
                return None
            pcred = ctypes.POINTER(cred_cls)()
            if not advapi32.CredReadW(WIN_KEYRING_TARGET, 1, 0, ctypes.byref(pcred)):
                return None
            try:
                cred = pcred.contents
                if cred.CredentialBlobSize <= 0 or not cred.CredentialBlob:
                    return None
                raw_bytes = bytes(cred.CredentialBlob[:cred.CredentialBlobSize])
                raw = raw_bytes.decode("utf-8", errors="replace").strip()
                return raw or None
            except Exception:
                return None
            finally:
                advapi32.CredFree(pcred)

        # Linux Secret Service
        res = subprocess.run(
            ["secret-tool", "lookup", "service", KEYRING_SERVICE, "account", KEYRING_ACCOUNT],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            return None
        val = (res.stdout or "").strip()
        return val or None

    def write(self, secret):
        if not secret or not isinstance(secret, str):
            raise AccountSwitcherError("Cannot write empty secret to OS keyring.")
        if not self.available():
            raise AccountSwitcherError(f"Keyring backend '{self.kind()}' is unavailable.")

        if self.platform == "darwin":
            sec = "/usr/bin/security" if os.path.isfile("/usr/bin/security") else shutil.which("security")
            if "\n" not in secret and "\r" not in secret:
                escaped = secret.replace("\\", "\\\\").replace('"', '\\"')
                cmd_line = (
                    f'add-generic-password -U -s "{KEYRING_SERVICE}" '
                    f'-a "{KEYRING_ACCOUNT}" -w "{escaped}"\n'
                )
                res = subprocess.run(
                    [sec, "-i"],
                    input=cmd_line,
                    capture_output=True,
                    text=True,
                )
            else:
                res = subprocess.run(
                    [sec, "add-generic-password", "-U", "-s", KEYRING_SERVICE, "-a", KEYRING_ACCOUNT, "-w", secret],
                    capture_output=True,
                    text=True,
                )
            if res.returncode != 0:
                raise AccountSwitcherError(
                    f"macOS Keychain write failed: {(res.stderr or res.stdout or '').strip()}"
                )
            return

        if self.platform == "win32":
            advapi32, cred_cls = _win_advapi32()
            if advapi32 is None:
                raise AccountSwitcherError("Windows Credential Manager API is unavailable.")
            blob = secret.encode("utf-8")
            buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob) if blob else (ctypes.c_ubyte * 1)()
            cred = cred_cls()
            cred.Flags = 0
            cred.Type = 1
            cred.TargetName = WIN_KEYRING_TARGET
            cred.Comment = None
            cred.CredentialBlobSize = len(blob)
            cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
            cred.Persist = 2
            cred.AttributeCount = 0
            cred.Attributes = None
            cred.TargetAlias = None
            cred.UserName = KEYRING_ACCOUNT
            if not advapi32.CredWriteW(ctypes.byref(cred), 0):
                err = ctypes.get_last_error()
                raise AccountSwitcherError(f"Windows Credential Manager write failed (WinError {err}).")
            return

        res = subprocess.run(
            ["secret-tool", "store", "--label=Antigravity", "service", KEYRING_SERVICE, "account", KEYRING_ACCOUNT],
            input=secret,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise AccountSwitcherError(
                f"Linux Secret Service write failed: {(res.stderr or res.stdout or '').strip()}"
            )

    def delete(self):
        if not self.available():
            return
        if self.platform == "darwin":
            sec = "/usr/bin/security" if os.path.isfile("/usr/bin/security") else shutil.which("security")
            subprocess.run(
                [sec, "delete-generic-password", "-s", KEYRING_SERVICE, "-a", KEYRING_ACCOUNT],
                capture_output=True,
                text=True,
            )
            return
        if self.platform == "win32":
            advapi32, _ = _win_advapi32()
            if advapi32 is not None:
                advapi32.CredDeleteW(WIN_KEYRING_TARGET, 1, 0)
            return
        subprocess.run(
            ["secret-tool", "clear", "service", KEYRING_SERVICE, "account", KEYRING_ACCOUNT],
            capture_output=True,
            text=True,
        )


# ---------------------------------------------------------------------------
# Local File / App Storage / SQLite Store Discovery
# ---------------------------------------------------------------------------

def _token_file_paths():
    home = _home_dir()
    gemini = os.path.join(home, ".gemini")
    return {
        "cliToken": os.path.join(gemini, "antigravity-cli", "antigravity-oauth-token"),
        "standaloneToken": os.path.join(gemini, "jetski-standalone-oauth-token"),
        "oauthCreds": os.path.join(gemini, "oauth_creds.json"),
    }


def _app_storage_paths():
    home = _home_dir()
    candidates = [
        os.path.join(home, "Library", "Application Support", "Antigravity", "app_storage.json"),
        os.path.join(home, "Library", "Application Support", "Antigravity IDE", "app_storage.json"),
        os.path.join(home, ".config", "Antigravity", "app_storage.json"),
        os.path.join(home, ".config", "Antigravity IDE", "app_storage.json"),
    ]
    appdata = None if os.environ.get("AGY_HOME") else os.environ.get("APPDATA")
    if appdata:
        candidates.extend([
            os.path.join(appdata, "Antigravity", "app_storage.json"),
            os.path.join(appdata, "Antigravity IDE", "app_storage.json"),
        ])
    elif sys.platform == "win32":
        candidates.extend([
            os.path.join(home, "AppData", "Roaming", "Antigravity", "app_storage.json"),
            os.path.join(home, "AppData", "Roaming", "Antigravity IDE", "app_storage.json"),
        ])
    return list(dict.fromkeys(p for p in candidates if os.path.isfile(p)))


def _db_paths():
    home = _home_dir()
    candidates = [
        os.path.join(home, "Library", "Application Support", "Antigravity", "User", "globalStorage", "state.vscdb"),
        os.path.join(home, "Library", "Application Support", "Antigravity IDE", "User", "globalStorage", "state.vscdb"),
        os.path.join(home, ".config", "Antigravity", "User", "globalStorage", "state.vscdb"),
        os.path.join(home, ".config", "Antigravity IDE", "User", "globalStorage", "state.vscdb"),
    ]
    appdata = None if os.environ.get("AGY_HOME") else os.environ.get("APPDATA")
    if appdata:
        candidates.extend([
            os.path.join(appdata, "Antigravity", "User", "globalStorage", "state.vscdb"),
            os.path.join(appdata, "Antigravity IDE", "User", "globalStorage", "state.vscdb"),
        ])
    elif sys.platform == "win32":
        candidates.extend([
            os.path.join(home, "AppData", "Roaming", "Antigravity", "User", "globalStorage", "state.vscdb"),
            os.path.join(home, "AppData", "Roaming", "Antigravity IDE", "User", "globalStorage", "state.vscdb"),
        ])
    return list(dict.fromkeys(p for p in candidates if os.path.isfile(p)))


def _read_db_auth(db_path):
    out = {}
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        try:
            placeholders = ",".join("?" for _ in DB_AUTH_KEYS)
            rows = con.execute(
                f"SELECT key, value FROM ItemTable WHERE key IN ({placeholders})",
                DB_AUTH_KEYS,
            ).fetchall()
            for k, v in rows:
                out[k] = v
        finally:
            con.close()
    except sqlite3.Error:
        return {}
    return out


def _write_db_auth(db_path, values, clear_missing=False):
    if not os.path.isfile(db_path):
        return
    try:
        con = sqlite3.connect(db_path, timeout=4.0)
        try:
            cur = con.cursor()
            for key in DB_AUTH_KEYS:
                if key in values and values[key] is not None:
                    cur.execute(
                        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
                        (key, values[key]),
                    )
                elif clear_missing and key in DB_SESSION_KEYS:
                    cur.execute("DELETE FROM ItemTable WHERE key = ?", (key,))
            con.commit()
        finally:
            con.close()
    except sqlite3.Error as exc:
        raise AccountSwitcherError(f"Failed updating database {db_path}: {exc}") from exc


def _read_app_storage_keys(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {}
        return {k: data[k] for k in APP_STORAGE_KEYS if k in data}
    except Exception:
        return {}


def _write_app_storage_keys(path, updates, remove_keys=()):
    if not os.path.isfile(path):
        return
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return
        for k, v in (updates or {}).items():
            if v is None:
                data.pop(k, None)
            else:
                data[k] = v
        for k in remove_keys:
            data.pop(k, None)
        _write_secure_text(path, json.dumps(data, indent=2, ensure_ascii=False))
    except Exception as exc:
        raise AccountSwitcherError(f"Failed updating app_storage.json ({path}): {exc}") from exc


# ---------------------------------------------------------------------------
# Lock & Live State Snapshot / Restore
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def switch_lock(acc_dir=None):
    adir = acc_dir or accounts_dir()
    _ensure_secure_dir(adir)
    lock_path = os.path.join(adir, ".switch.lock")

    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    acquired = False
    try:
        for _ in range(10):
            try:
                if sys.platform == "win32":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError:
                time.sleep(0.15)

        if not acquired:
            raise AccountSwitcherError("Another account switch operation is currently in progress.")

        try:
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, json.dumps({"pid": os.getpid(), "at": time.time()}).encode("utf-8"))
        except OSError:
            pass

        yield
    finally:
        if acquired:
            try:
                if sys.platform == "win32":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def _has_db_session(dbs):
    """Return True if any discovered state.vscdb contains active session keys."""
    if not isinstance(dbs, dict):
        return False
    for vals in dbs.values():
        if not isinstance(vals, dict):
            continue
        for key in DB_SESSION_KEYS:
            val = vals.get(key)
            if isinstance(val, str) and val.strip():
                return True
    return False


def _has_session_credentials(state):
    if not isinstance(state, dict):
        return False
    return bool(state.get("keyring") or state.get("files") or _has_db_session(state.get("dbs")))


def _primary_db_token(dbs):
    if not isinstance(dbs, dict):
        return ""
    for vals in dbs.values():
        if not isinstance(vals, dict):
            continue
        for key in ("antigravityUnifiedStateSync.oauthToken", "google.google-antigravity", "antigravityAuthStatus"):
            val = vals.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _primary_token_from_state(state, include_keyring=True, require_usable=False):
    """Return the primary token string from a live/profile state dict."""
    if not isinstance(state, dict):
        return ""
    candidates = []
    if include_keyring:
        candidates.append(state.get("keyring"))
    files = state.get("files") or {}
    for cat in ("standaloneToken", "cliToken", "oauthCreds"):
        candidates.append(files.get(cat))
    for cand in candidates:
        if isinstance(cand, str) and cand.strip():
            if not require_usable or _has_usable_token(cand):
                return cand
    return _primary_db_token(state.get("dbs"))


def _extract_email_from_dbs(dbs):
    if not isinstance(dbs, dict):
        return ""
    for vals in dbs.values():
        if not isinstance(vals, dict):
            continue
        for key in (
            "antigravityAuthStatus",
            "antigravityUnifiedStateSync.oauthToken",
            "antigravityUnifiedStateSync.userStatus",
            "google.google-antigravity",
        ):
            val = vals.get(key)
            if isinstance(val, str) and val.strip():
                em = extract_email(val)
                if em:
                    return em
    return ""


def capture_live_state(keyring=None):
    """Capture current credentials across keyring, token files, app_storage, and DBs."""
    kr = keyring or KeyringBackend()
    kr_val = kr.read() if kr.available() else None

    files = {}
    for cat, path in _token_file_paths().items():
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as f:
                    txt = f.read().strip()
                if txt:
                    files[cat] = txt
            except OSError:
                pass

    app_storage = {}
    for p in _app_storage_paths():
        vals = _read_app_storage_keys(p)
        if vals:
            app_storage[p] = vals

    dbs = {}
    for p in _db_paths():
        vals = _read_db_auth(p)
        if vals:
            dbs[p] = vals

    primary_raw = _primary_token_from_state({"keyring": kr_val, "files": files, "dbs": dbs})
    email = extract_email(primary_raw)
    if not email:
        for val in files.values():
            email = extract_email(val)
            if email:
                break
    if not email:
        email = _extract_email_from_dbs(dbs)
    if not email:
        for _, vals in app_storage.items():
            em = normalize_email(vals.get("agy.onboarding.lastLoginUsername"))
            if em:
                email = em
                break

    return {
        "captured_at": _utc_now_iso(),
        "email": email,
        "fingerprint": token_fingerprint(primary_raw) if primary_raw else "",
        "keyring": kr_val,
        "files": files,
        "app_storage": app_storage,
        "dbs": dbs,
    }


def apply_live_state(state, keyring=None, clear_missing=True):
    """Write a captured state / profile dict across all local stores."""
    kr = keyring or KeyringBackend()
    kr_val = state.get("keyring")
    files = state.get("files") or {}

    if kr.available():
        if kr_val and _has_usable_token(kr_val):
            kr.write(kr_val)
        elif clear_missing:
            kr.delete()

    for cat, path in _token_file_paths().items():
        val = files.get(cat)
        if val and _has_usable_token(val):
            _write_secure_text(path, val)
        elif clear_missing and os.path.isfile(path):
            try:
                os.remove(path)
            except OSError:
                pass

    # app_storage.json: restore exact captured map or update email if present
    target_email = normalize_email(state.get("email"))
    stored_app = state.get("app_storage") or {}
    for p in _app_storage_paths():
        if p in stored_app:
            _write_app_storage_keys(p, stored_app[p])
        elif target_email:
            _write_app_storage_keys(p, {"agy.onboarding.lastLoginUsername": target_email})
        elif clear_missing:
            _write_app_storage_keys(p, {}, remove_keys=APP_STORAGE_KEYS)

    # state.vscdb (only if already exists on disk)
    stored_dbs = state.get("dbs") or {}
    for p in _db_paths():
        if p in stored_dbs:
            _write_db_auth(p, stored_dbs[p], clear_missing=clear_missing)
        elif clear_missing:
            _write_db_auth(p, {}, clear_missing=True)


def clear_active_session(keyring=None):
    """Sign out locally from all stores without touching saved profiles."""
    apply_live_state(
        {"email": "", "keyring": None, "files": {}, "app_storage": {}, "dbs": {}},
        keyring=keyring,
        clear_missing=True,
    )


def verify_live_state(expected_email, expected_fp, keyring=None):
    """Verify the active store reflects the expected fingerprint and email."""
    live = capture_live_state(keyring=keyring)
    if expected_fp and live.get("fingerprint") != expected_fp:
        return False, f"fingerprint mismatch (got {live.get('fingerprint', '')[:12]}, expected {expected_fp[:12]})"
    if expected_email and live.get("email") and live.get("email") != expected_email:
        return False, f"email mismatch (got {live.get('email')}, expected {expected_email})"
    return True, "verified"


# ---------------------------------------------------------------------------
# Profile Management & Public API
# ---------------------------------------------------------------------------

def _profile_path(name, acc_dir=None):
    return os.path.join(acc_dir or accounts_dir(), f"{validate_profile_name(name)}.json")


_DPAPI_PREFIX = "dpapi-b64:"


def _dpapi_dlls(blob_cls):
    import ctypes.wintypes as wt

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    blob_ptr = ctypes.POINTER(blob_cls)
    crypt32.CryptProtectData.argtypes = [
        blob_ptr,
        wt.LPCWSTR,
        blob_ptr,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wt.DWORD,
        blob_ptr,
    ]
    crypt32.CryptProtectData.restype = wt.BOOL

    crypt32.CryptUnprotectData.argtypes = [
        blob_ptr,
        ctypes.POINTER(wt.LPWSTR),
        blob_ptr,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wt.DWORD,
        blob_ptr,
    ]
    crypt32.CryptUnprotectData.restype = wt.BOOL

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return crypt32, kernel32


def _dpapi_protect(text):
    if sys.platform != "win32" or not isinstance(text, str) or not text or text.startswith(_DPAPI_PREFIX):
        return text
    import ctypes.wintypes as wt

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    crypt32, kernel32 = _dpapi_dlls(DATA_BLOB)
    raw = text.encode("utf-8")
    in_buf = (ctypes.c_byte * len(raw)).from_buffer_copy(raw)
    in_blob = DATA_BLOB(len(raw), in_buf)
    out_blob = DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), "agy", None, None, None, 0, ctypes.byref(out_blob)):
        return text
    try:
        enc = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return _DPAPI_PREFIX + base64.b64encode(enc).decode("ascii")
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(text):
    if sys.platform != "win32" or not isinstance(text, str) or not text.startswith(_DPAPI_PREFIX):
        return text
    import ctypes.wintypes as wt

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    crypt32, kernel32 = _dpapi_dlls(DATA_BLOB)
    raw = base64.b64decode(text[len(_DPAPI_PREFIX):].encode("ascii"))
    in_buf = (ctypes.c_byte * len(raw)).from_buffer_copy(raw)
    in_blob = DATA_BLOB(len(raw), in_buf)
    out_blob = DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
        raise AccountSwitcherError("Failed to decrypt saved Windows profile token (DPAPI).")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData).decode("utf-8")
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _transform_state_secrets(state, fn):
    out = dict(state)
    if isinstance(out.get("keyring"), str) and out["keyring"]:
        out["keyring"] = fn(out["keyring"])
    if isinstance(out.get("files"), dict):
        out["files"] = {
            k: (fn(v) if isinstance(v, str) else v)
            for k, v in out["files"].items()
        }
    if isinstance(out.get("dbs"), dict):
        new_dbs = {}
        for db_path, kv in out["dbs"].items():
            if isinstance(kv, dict):
                new_dbs[db_path] = {
                    k: (fn(v) if isinstance(v, str) else v)
                    for k, v in kv.items()
                }
            else:
                new_dbs[db_path] = kv
        out["dbs"] = new_dbs
    return out


def _protect_state_dict(state):
    return _transform_state_secrets(state, _dpapi_protect)


def _unprotect_state_dict(state):
    return _transform_state_secrets(state, _dpapi_unprotect)


def _load_profile(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("invalid profile json")
    return _unprotect_state_dict(data)


def _save_profile_file(profile, acc_dir=None):
    path = _profile_path(profile["name"], acc_dir)
    to_write = _protect_state_dict(profile)
    _write_secure_text(path, json.dumps(to_write, indent=2, ensure_ascii=False) + "\n")
    return path


def _merge_profile_from_live(prof, live):
    """Merge non-empty live stores into `prof` and return True if anything changed."""
    changed = False
    active_fp = live.get("fingerprint", "")
    active_email = normalize_email(live.get("email"))
    if active_fp and active_fp != (prof.get("fingerprint") or ""):
        prof["fingerprint"] = active_fp
        changed = True
    if active_email and active_email != normalize_email(prof.get("email")):
        prof["email"] = active_email
        changed = True
    if live.get("keyring") and live["keyring"] != prof.get("keyring"):
        prof["keyring"] = live["keyring"]
        changed = True

    for map_key in ("files", "app_storage", "dbs"):
        live_map = live.get(map_key) or {}
        if not live_map:
            continue
        prof_map = dict(prof.get(map_key) or {})
        map_changed = False
        for k, v in live_map.items():
            if isinstance(v, dict):
                merged_sub = dict(prof_map.get(k) or {})
                sub_changed = False
                for sk, sv in v.items():
                    if merged_sub.get(sk) != sv:
                        merged_sub[sk] = sv
                        sub_changed = True
                if sub_changed:
                    prof_map[k] = merged_sub
                    map_changed = True
            elif prof_map.get(k) != v:
                prof_map[k] = v
                map_changed = True
        if map_changed:
            prof[map_key] = prof_map
            changed = True

    if changed:
        prof["synced_at"] = _utc_now_iso()
    return changed


def _is_same_account_profile(prof, email, fp):
    p_email = normalize_email(prof.get("email"))
    p_fp = prof.get("fingerprint") or ""
    if email and p_email:
        return email == p_email
    if fp and p_fp:
        return fp == p_fp
    return False


def _choose_auto_profile_name(email, fp, adir):
    base = sanitize_profile_name(email) or (f"account-{fp[:8]}" if fp else "account")
    candidate = base
    path = _profile_path(candidate, adir)
    if os.path.isfile(path):
        try:
            old = _load_profile(path)
            if not _is_same_account_profile(old, email, fp):
                alt = sanitize_profile_name(email.replace("@", "-")) if email else ""
                if alt and alt != candidate:
                    candidate = alt
                    path = _profile_path(candidate, adir)
                if os.path.isfile(path):
                    old2 = _load_profile(path)
                    if not _is_same_account_profile(old2, email, fp):
                        suffix = (fp[:6] if fp else "2")
                        candidate = sanitize_profile_name(f"{candidate}-{suffix}")
                        idx = 2
                        while os.path.isfile(_profile_path(candidate, adir)):
                            old_n = _load_profile(_profile_path(candidate, adir))
                            if _is_same_account_profile(old_n, email, fp):
                                break
                            candidate = sanitize_profile_name(f"{base}-{idx}")
                            idx += 1
        except Exception:
            pass
    return candidate


def get_active_status(pdir=None, acc_dir=None, keyring=None):
    """Return active session info + matched profile name (syncs refreshed stores if matched)."""
    live = capture_live_state(keyring=keyring)
    active_email = live.get("email", "")
    active_fp = live.get("fingerprint", "")
    has_db_auth = _has_db_session(live.get("dbs"))
    signed_in = _has_session_credentials(live)

    matched_name = None
    synced = False
    adir = acc_dir or accounts_dir(pdir)
    if os.path.isdir(adir):
        for fname in sorted(os.listdir(adir)):
            if not fname.endswith(".json") or fname.startswith("."):
                continue
            full = os.path.join(adir, fname)
            try:
                prof = _load_profile(full)
            except Exception:
                continue
            pname = prof.get("name") or fname[:-5]
            p_email = normalize_email(prof.get("email"))
            p_fp = prof.get("fingerprint", "")
            is_match = False
            if active_fp and p_fp and active_fp == p_fp:
                is_match = True
            elif active_email and p_email and active_email == p_email:
                is_match = True
            if is_match:
                matched_name = pname
                # Keep refreshed OAuth tokens, files, app_storage, and DBs synchronized locally
                if signed_in and _merge_profile_from_live(prof, live):
                    try:
                        _save_profile_file(prof, adir)
                        synced = True
                    except Exception:
                        pass
                break

    return {
        "signed_in": signed_in,
        "email": active_email,
        "fingerprint": active_fp,
        "profile_name": matched_name,
        "synced": synced,
        "keyring_kind": (keyring or KeyringBackend()).kind(),
        "keyring_available": (keyring or KeyringBackend()).available(),
        "has_keyring": bool(live.get("keyring")),
        "has_db_auth": has_db_auth,
        "file_stores": sorted(live.get("files", {}).keys()),
        "db_count": len(live.get("dbs", {})),
    }


def list_accounts(pdir=None, acc_dir=None, keyring=None):
    """List saved accounts with active status (zero network requests)."""
    adir = acc_dir or accounts_dir(pdir)
    status = get_active_status(pdir=pdir, acc_dir=adir, keyring=keyring)
    items = []
    if os.path.isdir(adir):
        for fname in sorted(os.listdir(adir)):
            if not fname.endswith(".json") or fname.startswith("."):
                continue
            full = os.path.join(adir, fname)
            try:
                prof = _load_profile(full)
            except Exception:
                continue
            pname = prof.get("name") or fname[:-5]
            items.append({
                "name": pname,
                "email": prof.get("email") or "-",
                "fingerprint_short": (prof.get("fingerprint") or "")[:12],
                "saved_at": prof.get("saved_at") or "-",
                "last_switched_at": prof.get("last_switched_at") or prof.get("saved_at") or "-",
                "active": pname == status["profile_name"],
                "has_keyring": bool(prof.get("keyring")),
                "file_stores": sorted((prof.get("files") or {}).keys()),
            })
    return status, items


def save_current_account(name=None, pdir=None, acc_dir=None, keyring=None):
    """Snapshot currently logged-in account into a named profile."""
    adir = acc_dir or accounts_dir(pdir)
    with switch_lock(adir):
        live = capture_live_state(keyring=keyring)
        if not _has_session_credentials(live):
            raise AccountSwitcherError(
                "No active Antigravity login found. Sign into Antigravity first."
            )
        email = live.get("email", "")
        fp = live.get("fingerprint", "")
        chosen = name.strip() if name else ""
        if not chosen:
            chosen = _choose_auto_profile_name(email, fp, adir)
        else:
            chosen = sanitize_profile_name(chosen)
        validate_profile_name(chosen)

        now = _utc_now_iso()
        existing_saved_at = now
        path = _profile_path(chosen, adir)
        if os.path.isfile(path):
            try:
                old = _load_profile(path)
                existing_saved_at = old.get("saved_at") or now
            except Exception:
                pass

        profile = {
            "schema_version": SCHEMA_VERSION,
            "name": chosen,
            "email": email,
            "fingerprint": fp,
            "saved_at": existing_saved_at,
            "last_switched_at": now,
            "keyring": live.get("keyring"),
            "files": live.get("files") or {},
            "app_storage": live.get("app_storage") or {},
            "dbs": live.get("dbs") or {},
        }
        _save_profile_file(profile, adir)
        _clear_pending_add_snapshot(adir)
        return profile


def _clear_pending_add_snapshot(adir):
    pending_path = os.path.join(adir, ".pending_add_rollback.json")
    if os.path.isfile(pending_path):
        try:
            os.remove(pending_path)
        except OSError:
            pass


def _pending_add_is_active(adir):
    pending_path = os.path.join(adir, ".pending_add_rollback.json")
    if not os.path.isfile(pending_path):
        return False
    try:
        age = time.time() - os.path.getmtime(pending_path)
        if age > PENDING_ADD_STALE_SECONDS:
            _clear_pending_add_snapshot(adir)
            return False
        with open(pending_path, encoding="utf-8") as f:
            info = json.load(f)
        pid = info.get("started_pid")
        if isinstance(pid, int) and not agy_launcher._pid_alive(pid):
            _clear_pending_add_snapshot(adir)
            return False
    except Exception:
        pass
    return True


def _lock_is_active(adir):
    lock_path = os.path.join(adir, ".switch.lock")
    if not os.path.isfile(lock_path):
        return False
    try:
        fd = os.open(lock_path, os.O_RDWR)
    except OSError:
        return False
    try:
        if sys.platform == "win32":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except OSError:
        return True
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def auto_save_active_account(pdir=None, acc_dir=None, keyring=None):
    """
    Automatically snapshot any newly connected Antigravity account and keep
    already-saved profiles synced with updated tokens, files, app_storage, and DBs.

    Skips safely when an interactive add-account wizard or switch is in progress.
    """
    adir = acc_dir or accounts_dir(pdir)
    if _pending_add_is_active(adir) or _lock_is_active(adir):
        return {"action": "skipped", "profile_name": None, "email": ""}

    status = get_active_status(pdir=pdir, acc_dir=adir, keyring=keyring)
    if not status.get("signed_in"):
        return {"action": "none", "profile_name": None, "email": status.get("email", "")}

    if status.get("profile_name"):
        return {
            "action": "synced" if status.get("synced") else "none",
            "profile_name": status["profile_name"],
            "email": status.get("email", ""),
        }

    prof = save_current_account(None, pdir=pdir, acc_dir=adir, keyring=keyring)
    return {
        "action": "saved",
        "profile_name": prof["name"],
        "email": prof.get("email", ""),
    }


def _relaunch_antigravity(pdir, attach_proxy=True, port=None):
    app_path = agy_launcher.find_antigravity_app()
    if not app_path:
        return "Antigravity app not found; please open it manually."

    if attach_proxy:
        preferred = port or int(os.environ.get("AGY_PROXY_PORT", agy_launcher.DEFAULT_PORT))
        active_port = agy_launcher.find_healthy_port(preferred, pdir, check_fallbacks=True)
        if active_port is None:
            proxy_script = agy_launcher.find_proxy_script(pdir)
            if proxy_script and agy_launcher.find_openssl():
                active_port, _ = agy_launcher.start_proxy_if_needed(
                    proxy_script, preferred_port=preferred, proxy_dir=pdir
                )
        if active_port is not None:
            ca_only, cert_file, ca_issue = agy_launcher._check_ca_files(pdir)
            if ca_issue is None:
                issue = agy_launcher.launch_antigravity_app(
                    app_path, active_port, ca_only, cert_file, keep_running=False, proxy_dir=pdir
                )
                return None if issue is None else issue.problem_en

    # Plain launch without proxy (when user disabled proxy)
    try:
        if sys.platform == "darwin":
            cmd = ["open", "-a", app_path] if os.path.isdir(app_path) and app_path.endswith(".app") else ["open", "-b", agy_launcher.MAC_BUNDLE_ID]
            subprocess.run(cmd, capture_output=True, check=False)
        else:
            subprocess.Popen(
                [app_path],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                **agy_launcher._detached_flags(),
            )
        return None
    except OSError as exc:
        return str(exc)


def switch_account(name, restart=True, attach_proxy=True, pdir=None, acc_dir=None, keyring=None):
    """
    Switch active Antigravity session to `name` with lock, verify, and rollback.

    Returns dict with target profile info and optional warning string.
    """
    pdir = pdir or _proxy_dir()
    adir = acc_dir or accounts_dir(pdir)
    validate_profile_name(name)
    path = _profile_path(name, adir)
    if not os.path.isfile(path):
        raise AccountSwitcherError(f"Profile '{name}' does not exist.")

    target = _load_profile(path)
    if not _has_session_credentials(target):
        raise AccountSwitcherError(f"Profile '{name}' contains no usable tokens.")

    kr = keyring or KeyringBackend()

    with switch_lock(adir):
        previous = capture_live_state(keyring=kr)
        rollback_path = os.path.join(adir, ".rollback.json")
        _write_secure_text(
            rollback_path,
            json.dumps(_protect_state_dict(previous), indent=2, ensure_ascii=False),
        )

        if restart and agy_launcher._is_antigravity_running():
            if not agy_launcher._quit_antigravity(timeout=8.0):
                raise AccountSwitcherError(
                    "Could not close Antigravity cleanly. Please quit Antigravity and retry."
                )

        expected_raw = _primary_token_from_state(
            target,
            include_keyring=kr.available(),
            require_usable=True,
        )
        expected_fp = token_fingerprint(expected_raw) if expected_raw else (target.get("fingerprint") or "")
        expected_email = normalize_email(target.get("email")) or extract_email(expected_raw)

        try:
            apply_live_state(target, keyring=kr, clear_missing=True)
            ok, reason = verify_live_state(
                expected_email,
                expected_fp,
                keyring=kr,
            )
            if not ok:
                raise AccountSwitcherError(f"Verification failed after switch: {reason}")
        except Exception as exc:
            try:
                apply_live_state(previous, keyring=kr, clear_missing=True)
            except Exception:
                raise AccountSwitcherError(
                    f"Switch failed ({exc}) and automatic rollback encountered an error. "
                    f"Snapshot preserved at {rollback_path}."
                ) from exc
            raise AccountSwitcherError(f"Switch failed ({exc}); previous account restored.") from exc

        if expected_fp and target.get("fingerprint") != expected_fp:
            target["fingerprint"] = expected_fp
        if expected_email and not normalize_email(target.get("email")):
            target["email"] = expected_email
        target["last_switched_at"] = _utc_now_iso()
        _save_profile_file(target, adir)
        _clear_pending_add_snapshot(adir)
        try:
            if os.path.isfile(rollback_path):
                os.remove(rollback_path)
        except OSError:
            pass

    launch_warning = None
    if restart:
        launch_warning = _relaunch_antigravity(pdir, attach_proxy=attach_proxy)

    return {"profile": target, "launch_warning": launch_warning}


def delete_account(name, pdir=None, acc_dir=None):
    adir = acc_dir or accounts_dir(pdir)
    path = _profile_path(name, adir)
    if not os.path.isfile(path):
        raise AccountSwitcherError(f"Profile '{name}' not found.")
    os.remove(path)


def begin_add_account(pdir=None, acc_dir=None, keyring=None, attach_proxy=True):
    """
    Cancel-safe step 1 of adding a new account:
    Snapshots current live account, clears active session, and opens Antigravity
    so the user can complete official Google sign-in normally.
    """
    pdir = pdir or _proxy_dir()
    adir = acc_dir or accounts_dir(pdir)
    kr = keyring or KeyringBackend()

    with switch_lock(adir):
        previous = capture_live_state(keyring=kr)
        snapshot_data = _protect_state_dict(previous)
        snapshot_data["started_pid"] = os.getpid()
        snapshot_path = os.path.join(adir, ".pending_add_rollback.json")
        _write_secure_text(snapshot_path, json.dumps(snapshot_data, indent=2, ensure_ascii=False))

        # Auto-save/refresh current account if it has active credentials so it's never lost
        if _has_session_credentials(previous):
            prev_email = previous.get("email", "")
            prev_fp = previous.get("fingerprint", "")
            # Update matched existing profile or create a disambiguated one
            matched_existing = False
            if os.path.isdir(adir):
                for fname in sorted(os.listdir(adir)):
                    if not fname.endswith(".json") or fname.startswith("."):
                        continue
                    try:
                        prof = _load_profile(os.path.join(adir, fname))
                    except Exception:
                        continue
                    if _is_same_account_profile(prof, normalize_email(prev_email), prev_fp):
                        if _merge_profile_from_live(prof, previous):
                            _save_profile_file(prof, adir)
                        matched_existing = True
                        break
            if not matched_existing:
                auto_name = _choose_auto_profile_name(normalize_email(prev_email), prev_fp, adir)
                if auto_name:
                    _save_profile_file(
                        {
                            "schema_version": SCHEMA_VERSION,
                            "name": auto_name,
                            "email": prev_email,
                            "fingerprint": prev_fp,
                            "saved_at": _utc_now_iso(),
                            "last_switched_at": _utc_now_iso(),
                            "keyring": previous.get("keyring"),
                            "files": previous.get("files") or {},
                            "app_storage": previous.get("app_storage") or {},
                            "dbs": previous.get("dbs") or {},
                        },
                        adir,
                    )

        if agy_launcher._is_antigravity_running():
            if not agy_launcher._quit_antigravity(timeout=8.0):
                raise AccountSwitcherError("Could not close Antigravity cleanly.")

        clear_active_session(keyring=kr)

    launch_warning = _relaunch_antigravity(pdir, attach_proxy=attach_proxy)
    return {
        "previous_email": previous.get("email", ""),
        "previous_fp": previous.get("fingerprint", ""),
        "snapshot_path": snapshot_path,
        "launch_warning": launch_warning,
    }


def finish_add_account(name=None, pdir=None, acc_dir=None, keyring=None):
    """Cancel-safe step 2: capture newly signed-in account and remove pending rollback."""
    pdir = pdir or _proxy_dir()
    adir = acc_dir or accounts_dir(pdir)
    profile = save_current_account(name=name, pdir=pdir, acc_dir=adir, keyring=keyring)
    snapshot_path = os.path.join(adir, ".pending_add_rollback.json")
    try:
        if os.path.isfile(snapshot_path):
            os.remove(snapshot_path)
    except OSError:
        pass
    return profile


def cancel_add_account(pdir=None, acc_dir=None, keyring=None, attach_proxy=True, restart=True):
    """Cancel-safe rollback: restore the account that was active before begin_add_account."""
    pdir = pdir or _proxy_dir()
    adir = acc_dir or accounts_dir(pdir)
    kr = keyring or KeyringBackend()
    snapshot_path = os.path.join(adir, ".pending_add_rollback.json")
    if not os.path.isfile(snapshot_path):
        raise AccountSwitcherError("No pending add-account snapshot to restore.")

    with switch_lock(adir):
        previous = _load_profile(snapshot_path)
        if restart and agy_launcher._is_antigravity_running():
            agy_launcher._quit_antigravity(timeout=8.0)
        apply_live_state(previous, keyring=kr, clear_missing=True)
        try:
            os.remove(snapshot_path)
        except OSError:
            pass

    if restart:
        _relaunch_antigravity(pdir, attach_proxy=attach_proxy)
    return previous


def doctor_accounts(pdir=None, acc_dir=None, keyring=None):
    """Inspect local store consistency without making any network calls."""
    kr = keyring or KeyringBackend()
    live = capture_live_state(keyring=kr)
    identities = {}
    if live.get("keyring"):
        identities[f"keyring:{kr.kind()}"] = {
            "email": extract_email(live["keyring"]) or "(unknown)",
            "fp": token_fingerprint(live["keyring"])[:12],
        }
    for cat, val in (live.get("files") or {}).items():
        identities[f"file:{cat}"] = {
            "email": extract_email(val) or "(unknown)",
            "fp": token_fingerprint(val)[:12],
        }
    for path, vals in (live.get("app_storage") or {}).items():
        em = normalize_email(vals.get("agy.onboarding.lastLoginUsername"))
        if em:
            identities["app_storage"] = {"email": em, "fp": "-"}

    unique_emails = sorted({v["email"] for v in identities.values() if v["email"] not in ("", "(unknown)")})
    unique_fps = sorted({v["fp"] for v in identities.values() if v["fp"] not in ("", "-")})
    conflict = len(unique_emails) > 1 or len(unique_fps) > 1
    status, items = list_accounts(pdir=pdir, acc_dir=acc_dir, keyring=kr)
    return {
        "ok": not conflict,
        "conflict": conflict,
        "unique_emails": unique_emails,
        "unique_fingerprints": unique_fps,
        "stores": identities,
        "active": status,
        "saved_count": len(items),
    }
