#!/usr/bin/env python3
"""Tests for agy_accounts.py and agy_panel.py."""
import base64
import json
import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

_TEST_TMP = tempfile.mkdtemp(prefix="agy_acc_test_")
os.environ["AGY_HOME"] = _TEST_TMP
os.environ["HOME"] = _TEST_TMP
os.environ["AGY_PROXY_DIR"] = os.path.join(_TEST_TMP, ".config", "agy-proxy")

import agy_accounts  # noqa: E402
import agy_launcher  # noqa: E402
import agy_panel  # noqa: E402


def tearDownModule():
    shutil.rmtree(_TEST_TMP, ignore_errors=True)


def _make_jwt(email):
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode("ascii").rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps({"email": email}).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{hdr}.{body}.sig"


def _make_keyring_blob(email, refresh_tok, access_tok="acc-1"):
    payload = {
        "access_token": access_tok,
        "refresh_token": refresh_tok,
        "id_token": _make_jwt(email),
    }
    raw = json.dumps(payload).encode("utf-8")
    return agy_accounts.GO_KEYRING_PREFIX + base64.b64encode(raw).decode("ascii")


class FakeKeyring(agy_accounts.KeyringBackend):
    def __init__(self, initial=None, avail=True):
        super().__init__("darwin")
        self._val = initial
        self._avail = avail

    def available(self):
        return self._avail

    def read(self):
        return self._val

    def write(self, secret):
        self._val = secret

    def delete(self):
        self._val = None


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestAccountSwitcherCore(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(dir=_TEST_TMP)
        self.pdir = os.path.join(self.home, ".config", "agy-proxy")
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "AGY_HOME": self.home,
                "HOME": self.home,
                "AGY_PROXY_DIR": self.pdir,
                "AGY_ACCOUNTS_DIR": os.path.join(self.pdir, "accounts"),
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        shutil.rmtree(self.home, ignore_errors=True)

    def test_decode_and_extract_email_and_fingerprint(self):
        blob = _make_keyring_blob("Alice.User@Gmail.com", "ref-alice-1")
        self.assertEqual(agy_accounts.extract_email(blob), "alice.user@gmail.com")
        fp1 = agy_accounts.token_fingerprint(blob)
        blob2 = _make_keyring_blob("Alice.User@Gmail.com", "ref-alice-1", access_tok="acc-2")
        self.assertEqual(agy_accounts.token_fingerprint(blob2), fp1)

    def test_save_list_switch_and_auto_sync(self):
        t1 = _make_keyring_blob("one@example.com", "ref-1")
        t2 = _make_keyring_blob("two@example.com", "ref-2")
        kr = FakeKeyring(t1)

        # Also create app_storage.json + cli token to verify multi-store sync
        app_storage = os.path.join(self.home, "Library", "Application Support", "Antigravity", "app_storage.json")
        os.makedirs(os.path.dirname(app_storage), exist_ok=True)
        with open(app_storage, "w", encoding="utf-8") as f:
            json.dump({"agy.onboarding.lastLoginUsername": "one@example.com"}, f)

        cli_tok = os.path.join(self.home, ".gemini", "antigravity-cli", "antigravity-oauth-token")
        os.makedirs(os.path.dirname(cli_tok), exist_ok=True)
        with open(cli_tok, "w", encoding="utf-8") as f:
            f.write(json.dumps({"refresh_token": "ref-1", "id_token": _make_jwt("one@example.com")}))

        p1 = agy_accounts.save_current_account("work", pdir=self.pdir, keyring=kr)
        self.assertEqual(p1["name"], "work")
        self.assertEqual(p1["email"], "one@example.com")

        # Simulate logging into account 2
        kr.write(t2)
        with open(cli_tok, "w", encoding="utf-8") as f:
            f.write(json.dumps({"refresh_token": "ref-2", "id_token": _make_jwt("two@example.com")}))
        p2 = agy_accounts.save_current_account(None, pdir=self.pdir, keyring=kr)
        self.assertEqual(p2["name"], "two")

        # Switch back to 'work' (no app restart in test)
        res = agy_accounts.switch_account("work", restart=False, pdir=self.pdir, keyring=kr)
        self.assertEqual(res["profile"]["name"], "work")
        self.assertEqual(kr.read(), t1)
        with open(app_storage, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["agy.onboarding.lastLoginUsername"], "one@example.com")

        # Simulate refreshed token for same email -> list_accounts syncs it
        t1_refreshed = _make_keyring_blob("one@example.com", "ref-1-rotated")
        kr.write(t1_refreshed)
        status, items = agy_accounts.list_accounts(pdir=self.pdir, keyring=kr)
        self.assertEqual(status["profile_name"], "work")
        work_item = next(x for x in items if x["name"] == "work")
        self.assertTrue(work_item["active"])
        self.assertEqual(work_item["fingerprint_short"], agy_accounts.token_fingerprint(t1_refreshed)[:12])

    def test_switch_rollback_on_verification_failure(self):
        t1 = _make_keyring_blob("one@example.com", "ref-1")
        t2 = _make_keyring_blob("two@example.com", "ref-2")
        kr = FakeKeyring(t1)
        agy_accounts.save_current_account("one", pdir=self.pdir, keyring=kr)
        kr.write(t2)
        agy_accounts.save_current_account("two", pdir=self.pdir, keyring=kr)

        with mock.patch.object(agy_accounts, "verify_live_state", return_value=(False, "simulated mismatch")):
            with self.assertRaises(agy_accounts.AccountSwitcherError) as ctx:
                agy_accounts.switch_account("one", restart=False, pdir=self.pdir, keyring=kr)
        self.assertIn("previous account restored", str(ctx.exception))
        # Rolled back to 'two'
        self.assertEqual(kr.read(), t2)

    def test_switch_heals_stale_profile_fingerprint_and_verifies_written_token(self):
        t1 = _make_keyring_blob("one@example.com", "ref-1")
        t2 = _make_keyring_blob("two@example.com", "ref-2")
        kr = FakeKeyring(t1)
        p1 = agy_accounts.save_current_account("one", pdir=self.pdir, keyring=kr)
        kr.write(t2)
        agy_accounts.save_current_account("two", pdir=self.pdir, keyring=kr)

        # Simulate a profile saved with a stale/mismatched fingerprint metadata field
        p1_path = agy_accounts._profile_path("one", agy_accounts.accounts_dir(self.pdir))
        p1["fingerprint"] = "0" * 64
        with open(p1_path, "w", encoding="utf-8") as f:
            json.dump(p1, f)

        res = agy_accounts.switch_account("one", restart=False, pdir=self.pdir, keyring=kr)
        expected_fp = agy_accounts.token_fingerprint(t1)
        self.assertEqual(kr.read(), t1)
        self.assertEqual(res["profile"]["fingerprint"], expected_fp)
        reloaded = agy_accounts._load_profile(p1_path)
        self.assertEqual(reloaded["fingerprint"], expected_fp)

        # Still fails and rolls back if keyring write silently leaves the wrong token
        with mock.patch.object(kr, "write", side_effect=lambda _secret: None):
            with self.assertRaises(agy_accounts.AccountSwitcherError) as ctx:
                agy_accounts.switch_account("two", restart=False, pdir=self.pdir, keyring=kr)
        self.assertIn("fingerprint mismatch", str(ctx.exception))
        self.assertEqual(kr.read(), t1)

    def test_cancel_safe_add_account_flow(self):
        t1 = _make_keyring_blob("first@example.com", "ref-first")
        kr = FakeKeyring(t1)
        with mock.patch.object(agy_launcher, "_is_antigravity_running", return_value=False), \
             mock.patch.object(agy_accounts, "_relaunch_antigravity", return_value=None):
            info = agy_accounts.begin_add_account(pdir=self.pdir, keyring=kr)
            self.assertEqual(info["previous_email"], "first@example.com")
            self.assertIsNone(kr.read())  # cleared for fresh sign-in

            # Cancel restores previous account
            agy_accounts.cancel_add_account(pdir=self.pdir, keyring=kr, restart=False)
            self.assertEqual(kr.read(), t1)

            # Complete flow saves new account
            agy_accounts.begin_add_account(pdir=self.pdir, keyring=kr)
            t2 = _make_keyring_blob("second@example.com", "ref-second")
            kr.write(t2)
            prof = agy_accounts.finish_add_account(name="second", pdir=self.pdir, keyring=kr)
            self.assertEqual(prof["email"], "second@example.com")

    def test_doctor_detects_store_conflict(self):
        t1 = _make_keyring_blob("one@example.com", "ref-1")
        kr = FakeKeyring(t1)
        cli_tok = os.path.join(self.home, ".gemini", "antigravity-cli", "antigravity-oauth-token")
        os.makedirs(os.path.dirname(cli_tok), exist_ok=True)
        with open(cli_tok, "w", encoding="utf-8") as f:
            f.write(json.dumps({"refresh_token": "ref-other", "id_token": _make_jwt("other@example.com")}))

        rep = agy_accounts.doctor_accounts(pdir=self.pdir, keyring=kr)
        self.assertFalse(rep["ok"])
        self.assertTrue(rep["conflict"])
        self.assertEqual(rep["unique_emails"], ["one@example.com", "other@example.com"])

    def test_sqlite_state_vscdb_roundtrip(self):
        db_path = os.path.join(self.home, ".config", "Antigravity", "User", "globalStorage", "state.vscdb")
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        con = sqlite3.connect(db_path)
        con.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)")
        con.execute("INSERT INTO ItemTable VALUES (?, ?)", ("antigravityAuthStatus", '{"email":"one@example.com"}'))
        con.commit()
        con.close()

        t1 = _make_keyring_blob("one@example.com", "ref-1")
        kr = FakeKeyring(t1)
        agy_accounts.save_current_account("one", pdir=self.pdir, keyring=kr)
        agy_accounts.clear_active_session(keyring=kr)
        self.assertEqual(agy_accounts._read_db_auth(db_path), {})

        agy_accounts.switch_account("one", restart=False, pdir=self.pdir, keyring=kr)
        self.assertEqual(
            agy_accounts._read_db_auth(db_path).get("antigravityAuthStatus"),
            '{"email":"one@example.com"}',
        )

    def test_nested_token_json_fingerprint_and_email(self):
        blob1 = json.dumps({
            "token": {"access_token": "acc-1", "refresh_token": "ref-nested-1", "expiry": "2026-01-01"},
            "id_token_email": "Nested.User@Gmail.com",
        })
        blob2 = json.dumps({
            "token": {"access_token": "acc-2", "refresh_token": "ref-nested-1", "expiry": "2026-01-02"},
            "id_token_email": "Nested.User@Gmail.com",
        })
        self.assertTrue(agy_accounts._has_usable_token(blob1))
        self.assertEqual(agy_accounts.extract_email(blob1), "nested.user@gmail.com")
        self.assertEqual(agy_accounts.token_fingerprint(blob1), agy_accounts.token_fingerprint(blob2))

    def test_auto_save_active_account_new_sync_collision_and_skip(self):
        # 1. New account saved automatically even without email (falls back to fingerprint)
        no_email_blob = json.dumps({"token": {"access_token": "a1", "refresh_token": "ref-no-email"}})
        kr = FakeKeyring(no_email_blob)
        res1 = agy_accounts.auto_save_active_account(pdir=self.pdir, keyring=kr)
        self.assertEqual(res1["action"], "saved")
        self.assertTrue(res1["profile_name"].startswith("account-"))

        # 2. When DB & app_storage appear later for the same account, auto_save syncs them
        if sys.platform == "win32":
            db_path = os.path.join(self.home, "AppData", "Roaming", "Antigravity", "User", "globalStorage", "state.vscdb")
        elif sys.platform == "darwin":
            db_path = os.path.join(self.home, "Library", "Application Support", "Antigravity", "User", "globalStorage", "state.vscdb")
        else:
            db_path = os.path.join(self.home, ".config", "Antigravity", "User", "globalStorage", "state.vscdb")
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        con = sqlite3.connect(db_path)
        con.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)")
        con.execute("INSERT INTO ItemTable VALUES (?, ?)", ("antigravityAuthStatus", '{"email":"first@gmail.com"}'))
        con.commit()
        con.close()

        res2 = agy_accounts.auto_save_active_account(pdir=self.pdir, keyring=kr)
        self.assertEqual(res2["action"], "synced")
        self.assertEqual(res2["email"], "first@gmail.com")
        saved_prof = agy_accounts._load_profile(agy_accounts._profile_path(res1["profile_name"], agy_accounts.accounts_dir(self.pdir)))
        self.assertEqual(saved_prof["dbs"][db_path]["antigravityAuthStatus"], '{"email":"first@gmail.com"}')

        # 3. Same local-part email under another domain does not overwrite existing profile
        kr.write(_make_keyring_blob("alice@gmail.com", "ref-alice-1"))
        res3 = agy_accounts.auto_save_active_account(pdir=self.pdir, keyring=kr)
        self.assertEqual(res3["action"], "saved")
        self.assertEqual(res3["profile_name"], "alice")

        kr.write(_make_keyring_blob("alice@company.com", "ref-alice-2"))
        res4 = agy_accounts.auto_save_active_account(pdir=self.pdir, keyring=kr)
        self.assertEqual(res4["action"], "saved")
        self.assertNotEqual(res4["profile_name"], "alice")
        _, items = agy_accounts.list_accounts(pdir=self.pdir, keyring=kr)
        emails = {it["email"] for it in items}
        self.assertIn("alice@gmail.com", emails)
        self.assertIn("alice@company.com", emails)

        # 4. Active pending add-account rollback skips auto-save
        pending_path = os.path.join(agy_accounts.accounts_dir(self.pdir), ".pending_add_rollback.json")
        with open(pending_path, "w", encoding="utf-8") as f:
            json.dump({"email": "alice@company.com", "started_pid": os.getpid()}, f)
        kr.write(_make_keyring_blob("temp@example.com", "ref-temp"))
        res_skip = agy_accounts.auto_save_active_account(pdir=self.pdir, keyring=kr)
        self.assertEqual(res_skip["action"], "skipped")

        # 5. Stale pending add-account rollback (dead starter PID or expired age) is cleared automatically
        with open(pending_path, "w", encoding="utf-8") as f:
            json.dump({"email": "alice@company.com", "started_pid": 999999}, f)
        with mock.patch.object(agy_launcher, "_pid_alive", return_value=False):
            res_recover = agy_accounts.auto_save_active_account(pdir=self.pdir, keyring=kr)
        self.assertEqual(res_recover["action"], "saved")
        self.assertEqual(res_recover["email"], "temp@example.com")
        self.assertFalse(os.path.isfile(pending_path))


class TestTerminalPanelAndServiceToggle(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(dir=_TEST_TMP)
        self.pdir = os.path.join(self.home, ".config", "agy-proxy")
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "AGY_HOME": self.home,
                "HOME": self.home,
                "AGY_PROXY_DIR": self.pdir,
                "AGY_ACCOUNTS_DIR": os.path.join(self.pdir, "accounts"),
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        shutil.rmtree(self.home, ignore_errors=True)

    def test_enable_status_and_disable_proxy_lifecycle(self):
        port = _free_port()
        with mock.patch.object(agy_panel, "_service_status", return_value=("LaunchAgent", False, False)), \
             mock.patch.object(agy_launcher, "_list_antigravity_pids", return_value=[]), \
             mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
            ok, msg, active_port = agy_panel.enable_proxy_service(preferred_port=port, pdir=self.pdir)
            self.assertTrue(ok, msg)
            self.assertEqual(active_port, port)

            st = agy_panel.collect_system_status(preferred_port=port, pdir=self.pdir)
            self.assertTrue(st["proxy_running"])
            self.assertEqual(st["proxy_port"], port)

            ok2, msg2 = agy_panel.disable_proxy_service(preferred_port=port, pdir=self.pdir)
            self.assertTrue(ok2, msg2)
            self.assertFalse(agy_launcher.is_proxy_healthy(port))

    def test_prompt_handles_broken_utf8_bytes_and_persian_digits(self):
        class FakeStdin:
            def __init__(self, data):
                import io
                self.buffer = io.BytesIO(data)
                self.encoding = "utf-8"

            def isatty(self):
                return True

        with mock.patch.object(sys, "stdin", FakeStdin(b"\xdb4\n")):
            self.assertEqual(agy_panel._prompt("Select: ", normalize_digits=True), "4")

        with mock.patch.object(sys, "stdin", FakeStdin("\u06f4\n".encode("utf-8"))):
            self.assertEqual(agy_panel._prompt("Select: ", normalize_digits=True), "4")

        with mock.patch("builtins.input", side_effect=UnicodeDecodeError("utf-8", b"\xdb", 0, 1, "bad")):
            self.assertEqual(agy_panel._prompt("Select: ", normalize_digits=True), "")

    def test_auto_startup_connect_attaches_and_skips_when_already_attached(self):
        port = _free_port()
        ok_diag = [
            agy_launcher.CheckResult("Python 3.8+", True, "ok"),
            agy_launcher.CheckResult("Proxy Service", False, "Not running", agy_launcher.DiagnosticIssue(
                "PROXY_NOT_RUNNING", "t", "t", "p", "p", ["s"], ["s"]
            )),
        ]
        with mock.patch.object(agy_launcher, "run_diagnostics", return_value=ok_diag), \
             mock.patch.object(agy_panel, "enable_proxy_service", return_value=(True, "ok", port)), \
             mock.patch.object(agy_launcher, "_list_antigravity_pids", return_value=[111]), \
             mock.patch.object(agy_launcher, "find_unattached_antigravity", return_value=[111]), \
             mock.patch.object(agy_launcher, "is_process_attached", return_value=False), \
             mock.patch.object(agy_launcher, "run_one_click", return_value=0) as m_launch:
            ok, msg = agy_panel.auto_startup_connect(preferred_port=port, pdir=self.pdir)
            self.assertTrue(ok)
            self.assertIn("Re-attached", msg)
            m_launch.assert_called_once()

        # Already running & attached -> does not restart Antigravity
        with mock.patch.object(agy_launcher, "run_diagnostics", return_value=ok_diag), \
             mock.patch.object(agy_panel, "enable_proxy_service", return_value=(True, "ok", port)), \
             mock.patch.object(agy_launcher, "_list_antigravity_pids", return_value=[111]), \
             mock.patch.object(agy_launcher, "find_unattached_antigravity", return_value=[]), \
             mock.patch.object(agy_launcher, "is_process_attached", return_value=True), \
             mock.patch.object(agy_launcher, "run_one_click", return_value=0) as m_launch:
            ok, msg = agy_panel.auto_startup_connect(preferred_port=port, pdir=self.pdir)
            self.assertTrue(ok)
            self.assertIn("Antigravity attached", msg)
            m_launch.assert_not_called()

        # Not running -> does NOT auto-launch Antigravity
        with mock.patch.object(agy_launcher, "run_diagnostics", return_value=ok_diag), \
             mock.patch.object(agy_panel, "enable_proxy_service", return_value=(True, "ok", port)), \
             mock.patch.object(agy_launcher, "_list_antigravity_pids", return_value=[]), \
             mock.patch.object(agy_launcher, "run_one_click", return_value=0) as m_launch:
            ok, msg = agy_panel.auto_startup_connect(preferred_port=port, pdir=self.pdir)
            self.assertTrue(ok)
            m_launch.assert_not_called()

    def test_auto_save_active_if_needed(self):
        t1 = _make_keyring_blob("auto@example.com", "ref-auto")
        kr = FakeKeyring(t1)
        with mock.patch.object(agy_accounts, "KeyringBackend", return_value=kr):
            agy_panel._auto_save_active_if_needed(self.pdir)
            st, items = agy_accounts.list_accounts(pdir=self.pdir, keyring=kr)
            self.assertEqual(st["profile_name"], "auto")
            self.assertEqual(len(items), 1)

    def test_auto_startup_resolves_conflicting_unlocker(self):
        port = _free_port()
        conflict_issue = agy_launcher.DiagnosticIssue(
            "CONFLICTING_PROXY", "conflict", "conflict", "p", "p", ["s"], ["s"]
        )
        diag = [agy_launcher.CheckResult("Conflicting Proxies", False, "Found agunlocker", conflict_issue)]
        with mock.patch.object(agy_launcher, "run_diagnostics", return_value=diag), \
             mock.patch.object(agy_panel, "resolve_conflicting_unlockers", return_value=True) as m_res, \
             mock.patch.object(agy_panel, "enable_proxy_service", return_value=(True, "ok", port)), \
             mock.patch.object(agy_launcher, "_list_antigravity_pids", return_value=[111]), \
             mock.patch.object(agy_launcher, "find_unattached_antigravity", return_value=[]), \
             mock.patch.object(agy_launcher, "is_process_attached", return_value=True):
            ok, msg = agy_panel.auto_startup_connect(preferred_port=port, pdir=self.pdir)
            self.assertTrue(ok, msg)
            m_res.assert_called_once()

    def test_check_ip_status_flags_restricted_country_and_ok_country(self):
        class FakeResp:
            def __init__(self, body, status=200):
                self._body = body
                self.status = status

            def read(self):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with mock.patch("urllib.request.urlopen", side_effect=[
            FakeResp(json.dumps({"ip": "1.2.3.4", "country_code": "DE", "country": "Germany", "city": "Frankfurt", "connection": {"isp": "Deutsche Telekom"}}).encode()),
            FakeResp(json.dumps({"ip": "1.2.3.4"}).encode()),
            FakeResp(b"", status=404),
        ]):
            rep = agy_panel.check_ip_status(timeout=1.0)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["geo"]["ip"], "1.2.3.4")
            self.assertTrue(rep["google_ok"])
            self.assertEqual(rep["warnings"], [])

        with mock.patch("urllib.request.urlopen", side_effect=[
            FakeResp(json.dumps({"ip": "2001:1af8::1", "country_code": "NL", "country": "Netherlands", "city": "Amsterdam", "connection": {"isp": "LeaseWeb Netherlands B.V."}}).encode()),
            FakeResp(json.dumps({"ip": "9.9.9.9"}).encode()),
            FakeResp(b"", status=404),
        ]):
            rep = agy_panel.check_ip_status(timeout=1.0)
            self.assertTrue(any("Datacenter/IPv6" in w for w in rep["warnings"]))

        with mock.patch("urllib.request.urlopen", side_effect=[
            FakeResp(json.dumps({"ip": "5.6.7.8", "country_code": "IR", "country": "Iran", "city": "Tehran", "connection": {"isp": "LocalISP"}}).encode()),
            OSError("no v4"),
            OSError("timeout"),
        ]):
            rep = agy_panel.check_ip_status(timeout=1.0)
            self.assertFalse(rep["ok"])
            self.assertFalse(rep["google_ok"])
            self.assertEqual(len(rep["warnings"]), 2)

    def test_community_links_telegram_and_github_star(self):
        with mock.patch("webbrowser.open", return_value=True) as mock_open:
            msg_tg = agy_panel._open_community_link(agy_panel.TELEGRAM_GROUP_URL, "Telegram Group")
            msg_gh = agy_panel._open_community_link(agy_panel._github_repo_url(), "GitHub Repo")
        self.assertEqual(mock_open.call_args_list[0][0][0], "https://t.me/+oaiLS5lL1bk3OTk0")
        self.assertIn("github.com/", mock_open.call_args_list[1][0][0])
        self.assertIn("https://t.me/+oaiLS5lL1bk3OTk0", msg_tg)
        self.assertIn("github.com/", msg_gh)

        fake_st = {
            "proxy_running": False,
            "proxy_port": 8899,
            "service_enabled": False,
            "service_installed": False,
            "service_kind": "launchd",
            "ca_ready": True,
            "upstream_ok": True,
            "upstream_summary": "direct",
            "app_running": False,
            "app_attached": False,
            "active_account": {"signed_in": False, "email": "", "fingerprint": "", "profile_name": ""},
            "saved_accounts": [],
        }
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(agy_panel, "startup_with_checklist", return_value=(True, "ok", None)), \
             mock.patch.object(agy_panel, "collect_system_status", return_value=fake_st), \
             mock.patch.object(agy_panel, "_prompt", side_effect=["6", "7", "0"]), \
             mock.patch("webbrowser.open", return_value=True) as mock_open, \
             mock.patch("agy_version.check_for_updates", return_value=None):
            rc = agy_panel.run_interactive_panel(pdir=td)
        self.assertEqual(rc, 0)
        opened_urls = [c[0][0] for c in mock_open.call_args_list]
        self.assertEqual(opened_urls[0], "https://t.me/+oaiLS5lL1bk3OTk0")
        self.assertTrue(opened_urls[1].startswith("https://github.com/"))

    def test_dpapi_roundtrip_and_state_protection(self):
        sample = {
            "name": "dpapi-test",
            "keyring": "go-keyring-base64:eyJhY2Nlc3NfdG9rZW4iOiJzZWNyZXQifQ==",
            "files": {"cli": '{"refresh_token":"ref-dpapi"}'},
            "dbs": {"/tmp/state.vscdb": {"antigravityAuthStatus": '{"email":"u@example.com"}'}},
        }
        protected = agy_accounts._protect_state_dict(sample)
        if sys.platform == "win32":
            self.assertTrue(protected["keyring"].startswith(agy_accounts._DPAPI_PREFIX))
            self.assertTrue(protected["files"]["cli"].startswith(agy_accounts._DPAPI_PREFIX))
            self.assertTrue(
                protected["dbs"]["/tmp/state.vscdb"]["antigravityAuthStatus"].startswith(
                    agy_accounts._DPAPI_PREFIX
                )
            )
        restored = agy_accounts._unprotect_state_dict(protected)
        self.assertEqual(restored["keyring"], sample["keyring"])
        self.assertEqual(restored["files"], sample["files"])
        self.assertEqual(restored["dbs"], sample["dbs"])

    def test_disable_proxy_service_stops_proxy_and_watchdog(self):
        os.makedirs(self.pdir, exist_ok=True)
        for fname, val in (
            ("watch.pid", "11111\n"),
            ("proxy.pid", "22222\n"),
            ("proxy.port", "8899\n"),
            ("proxy.token", "tok-123\n"),
        ):
            with open(os.path.join(self.pdir, fname), "w", encoding="utf-8") as fh:
                fh.write(val)
        stopped = []
        with mock.patch.object(agy_panel, "_stop_pid", side_effect=lambda pid, **kw: stopped.append(pid) or True), \
             mock.patch.object(agy_launcher, "find_healthy_port", return_value=None), \
             mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
            ok, msg = agy_panel.disable_proxy_service(preferred_port=8899, pdir=self.pdir)
        self.assertTrue(ok, msg)
        self.assertIn(11111, stopped)
        self.assertIn(22222, stopped)
        for fname in ("watch.pid", "proxy.pid", "proxy.port", "proxy.token"):
            self.assertFalse(os.path.exists(os.path.join(self.pdir, fname)), fname)


if __name__ == "__main__":
    unittest.main()
