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
DB_SESSION_KEYS = tuple(k for k in DB_AUTH_KEYS if k != "google.google-antigravity")
APP_STORAGE_KEYS = (
    "agy.onboarding.lastLoginUsername",
    "agy.onboarding.lastLoginIsGcpTos",
)

LOCK_STALE_SECONDS = 25.0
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


def extract_email(raw_text):
    """Extract account email locally from token payload or JWT id_token."""
    payload = decode_token_payload(raw_text)
    if isinstance(payload, dict):
        for key in ("id_token_email", "email", "user_email", "account_email"):
            em = normalize_email(payload.get(key))
            if em:
                return em
        for jwt_key in ("id_token", "idToken"):
            claims = _decode_jwt_payload(payload.get(jwt_key))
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
        for key in ("refresh_token", "refreshToken", "access_token", "accessToken"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                secret = val.strip()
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
        for k in ("refresh_token", "refreshToken", "access_token", "accessToken", "id_token", "idToken"):
            v = payload.get(k)
            if isinstance(v, str) and v.strip():
                return True
    return len(raw_text.strip()) >= 16


# ---------------------------------------------------------------------------
# Cross-platform Keyring Backend
# ---------------------------------------------------------------------------

_WIN_CRED_PS = r"""
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public class AgyWinCred {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct CREDENTIAL {
        public uint Flags;
        public uint Type;
        public string TargetName;
        public string Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public string TargetAlias;
        public string UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);

    [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CredWrite(ref CREDENTIAL userCredential, uint flags);

    [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CredDelete(string target, uint type, uint flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern void CredFree(IntPtr cred);
}
"@
"""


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
            return bool(shutil.which("powershell") or shutil.which("powershell.exe"))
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
            script = _WIN_CRED_PS + f"""
$ptr = [IntPtr]::Zero
if (-not [AgyWinCred]::CredRead("{WIN_KEYRING_TARGET}", 1, 0, [ref]$ptr)) {{ exit 2 }}
try {{
    $cred = [Runtime.InteropServices.Marshal]::PtrToStructure($ptr, [type][AgyWinCred+CREDENTIAL])
    if ($cred.CredentialBlobSize -le 0) {{ exit 2 }}
    $bytes = New-Object byte[] $cred.CredentialBlobSize
    [Runtime.InteropServices.Marshal]::Copy($cred.CredentialBlob, $bytes, 0, $cred.CredentialBlobSize)
    [Console]::Out.Write([Convert]::ToBase64String($bytes))
}} finally {{
    [AgyWinCred]::CredFree($ptr)
}}
"""
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", "-"],
                input=script,
                capture_output=True,
                text=True,
                **agy_launcher._subprocess_flags(),
            )
            if res.returncode != 0 or not (res.stdout or "").strip():
                return None
            try:
                raw = base64.b64decode(res.stdout.strip().encode("ascii")).decode("utf-8")
                return raw.strip() or None
            except Exception:
                return None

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
            b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            script = _WIN_CRED_PS + f"""
$bytes = [Convert]::FromBase64String("{b64}")
$ptr = [Runtime.InteropServices.Marshal]::AllocHGlobal($bytes.Length)
try {{
    [Runtime.InteropServices.Marshal]::Copy($bytes, 0, $ptr, $bytes.Length)
    $cred = New-Object AgyWinCred+CREDENTIAL
    $cred.Type = 1
    $cred.TargetName = "{WIN_KEYRING_TARGET}"
    $cred.UserName = "{KEYRING_ACCOUNT}"
    $cred.CredentialBlobSize = [uint32]$bytes.Length
    $cred.CredentialBlob = $ptr
    $cred.Persist = 2
    if (-not [AgyWinCred]::CredWrite([ref]$cred, 0)) {{
        throw "CredWrite failed"
    }}
}} finally {{
    [Runtime.InteropServices.Marshal]::FreeHGlobal($ptr)
}}
"""
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", "-"],
                input=script,
                capture_output=True,
                text=True,
                **agy_launcher._subprocess_flags(),
            )
            if res.returncode != 0:
                raise AccountSwitcherError(
                    f"Windows Credential Manager write failed: {(res.stderr or res.stdout or '').strip()}"
                )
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
            script = _WIN_CRED_PS + f'[void][AgyWinCred]::CredDelete("{WIN_KEYRING_TARGET}", 1, 0)\n'
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", "-"],
                input=script,
                capture_output=True,
                text=True,
                **agy_launcher._subprocess_flags(),
            )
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
    appdata = os.environ.get("APPDATA")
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
    appdata = os.environ.get("APPDATA")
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

    acquired = False
    for _ in range(10):
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, json.dumps({"pid": os.getpid(), "at": time.time()}).encode("utf-8"))
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            stale = False
            try:
                with open(lock_path, encoding="utf-8") as f:
                    info = json.load(f)
                pid = info.get("pid")
                at = float(info.get("at", 0))
                if (time.time() - at) > LOCK_STALE_SECONDS or (
                    isinstance(pid, int) and not agy_launcher._pid_alive(pid)
                ):
                    stale = True
            except Exception:
                try:
                    if (time.time() - os.path.getmtime(lock_path)) > LOCK_STALE_SECONDS:
                        stale = True
                except OSError:
                    stale = True
            if stale:
                try:
                    os.remove(lock_path)
                    continue
                except OSError:
                    pass
            time.sleep(0.15)

    if not acquired:
        raise AccountSwitcherError("Another account switch operation is currently in progress.")
    try:
        yield
    finally:
        try:
            os.remove(lock_path)
        except OSError:
            pass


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

    primary_raw = kr_val or files.get("standaloneToken") or files.get("cliToken") or files.get("oauthCreds")
    email = extract_email(primary_raw)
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


def _load_profile(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("invalid profile json")
    return data


def _save_profile_file(profile, acc_dir=None):
    path = _profile_path(profile["name"], acc_dir)
    _write_secure_text(path, json.dumps(profile, indent=2, ensure_ascii=False) + "\n")
    return path


def get_active_status(pdir=None, acc_dir=None, keyring=None):
    """Return active session info + matched profile name (syncs refreshed token if matched)."""
    live = capture_live_state(keyring=keyring)
    active_email = live.get("email", "")
    active_fp = live.get("fingerprint", "")
    signed_in = bool(live.get("keyring") or live.get("files"))

    matched_name = None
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
                # Keep refreshed OAuth token synchronized locally without network calls
                if signed_in and active_fp and active_fp != p_fp:
                    prof["fingerprint"] = active_fp
                    if live.get("keyring"):
                        prof["keyring"] = live["keyring"]
                    if live.get("files"):
                        prof["files"] = live["files"]
                    if live.get("app_storage"):
                        prof["app_storage"] = live["app_storage"]
                    if live.get("dbs"):
                        prof["dbs"] = live["dbs"]
                    prof["synced_at"] = _utc_now_iso()
                    try:
                        _save_profile_file(prof, adir)
                    except Exception:
                        pass
                break

    return {
        "signed_in": signed_in,
        "email": active_email,
        "fingerprint": active_fp,
        "profile_name": matched_name,
        "keyring_kind": (keyring or KeyringBackend()).kind(),
        "keyring_available": (keyring or KeyringBackend()).available(),
        "has_keyring": bool(live.get("keyring")),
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
        if not live.get("keyring") and not live.get("files"):
            raise AccountSwitcherError(
                "No active Antigravity login found. Sign into Antigravity first."
            )
        email = live.get("email", "")
        chosen = name.strip() if name else ""
        if not chosen:
            chosen = sanitize_profile_name(email) or f"account-{live['fingerprint'][:8]}"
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
            "fingerprint": live.get("fingerprint", ""),
            "saved_at": existing_saved_at,
            "last_switched_at": now,
            "keyring": live.get("keyring"),
            "files": live.get("files") or {},
            "app_storage": live.get("app_storage") or {},
            "dbs": live.get("dbs") or {},
        }
        _save_profile_file(profile, adir)
        return profile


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
    if not target.get("keyring") and not target.get("files"):
        raise AccountSwitcherError(f"Profile '{name}' contains no usable tokens.")

    kr = keyring or KeyringBackend()

    with switch_lock(adir):
        previous = capture_live_state(keyring=kr)
        rollback_path = os.path.join(adir, ".rollback.json")
        _write_secure_text(rollback_path, json.dumps(previous, indent=2, ensure_ascii=False))

        if restart and agy_launcher._is_antigravity_running():
            if not agy_launcher._quit_antigravity(timeout=8.0):
                raise AccountSwitcherError(
                    "Could not close Antigravity cleanly. Please quit Antigravity and retry."
                )

        try:
            apply_live_state(target, keyring=kr, clear_missing=True)
            ok, reason = verify_live_state(
                normalize_email(target.get("email")),
                target.get("fingerprint", ""),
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

        target["last_switched_at"] = _utc_now_iso()
        _save_profile_file(target, adir)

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
        snapshot_path = os.path.join(adir, ".pending_add_rollback.json")
        _write_secure_text(snapshot_path, json.dumps(previous, indent=2, ensure_ascii=False))

        # Auto-save/refresh current account if it has an email so it's never lost
        if previous.get("email") and (previous.get("keyring") or previous.get("files")):
            auto_name = sanitize_profile_name(previous["email"])
            if auto_name and not os.path.isfile(_profile_path(auto_name, adir)):
                _save_profile_file(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "name": auto_name,
                        "email": previous["email"],
                        "fingerprint": previous.get("fingerprint", ""),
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
