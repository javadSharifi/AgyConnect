#!/usr/bin/env python3
"""Tests for agy_launcher.py and cross-platform agy_proxy.py helpers."""
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_TEST_TMP = tempfile.mkdtemp(prefix="agy_launcher_test_")
os.environ["HOME"] = _TEST_TMP
os.environ["AGY_PROXY_DIR"] = os.path.join(_TEST_TMP, ".config", "agy-proxy")

import agy_launcher  # noqa: E402
import agy_proxy  # noqa: E402


def tearDownModule():
    shutil.rmtree(_TEST_TMP, ignore_errors=True)


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestCrossPlatformProxyHelpers(unittest.TestCase):
    def test_gen_leaf_uses_temp_extfile_and_cleans_up(self):
        agy_proxy.ensure_ca()
        key, crt = agy_proxy.gen_leaf("daily-cloudcode-pa.googleapis.com")
        self.assertTrue(os.path.isfile(key))
        self.assertTrue(os.path.isfile(crt))
        leftovers = [f for f in os.listdir(agy_proxy.LEAF_DIR) if f.endswith((".ext", ".csr"))]
        self.assertEqual(leftovers, [])

    def test_intercept_hosts_and_snake_case_ineligible_tiers(self):
        self.assertIn("daily-cloudcode-pa.googleapis.com", agy_proxy.INTERCEPT_HOSTS)
        self.assertIn("cloudcode-pa.googleapis.com", agy_proxy.INTERCEPT_HOSTS)
        raw_head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
        raw_body = b'{"currentTier":{"id":"standard-tier"},"ineligible_tiers":[{"reasonCode":"UNSUPPORTED_LOCATION"}]}'
        _, out_body = agy_proxy.rewrite_response(raw_head, raw_body, allow_gzip=False)
        self.assertNotIn(b"ineligible_tiers", out_body)
        self.assertIn(b"standard-tier", out_body)


class TestDiagnosticsAndSolutions(unittest.TestCase):
    def test_upstream_self_loop_detected_with_solution(self):
        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": "http://127.0.0.1:8899"}, clear=False):
            res = agy_launcher.check_upstream_proxy(preferred_port=8899, proxy_dir=os.environ["AGY_PROXY_DIR"])
        self.assertFalse(res.ok)
        self.assertEqual(res.issue.code, "UPSTREAM_SELF_LOOP")
        self.assertTrue(res.issue.solutions_en)

    def test_upstream_unreachable_detected_with_solution(self):
        dead_port = _free_port()
        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": f"http://127.0.0.1:{dead_port}"}, clear=False):
            res = agy_launcher.check_upstream_proxy(preferred_port=8899, proxy_dir=os.environ["AGY_PROXY_DIR"])
        self.assertFalse(res.ok)
        self.assertEqual(res.issue.code, "UPSTREAM_UNREACHABLE")
        self.assertIn(str(dead_port), res.issue.problem_en)

    def test_upstream_invalid_url_detected(self):
        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": "ftp://bad-proxy"}, clear=False):
            res = agy_launcher.check_upstream_proxy(preferred_port=8899, proxy_dir=os.environ["AGY_PROXY_DIR"])
        self.assertFalse(res.ok)
        self.assertEqual(res.issue.code, "UPSTREAM_INVALID")

    def test_app_override_and_missing_issue(self):
        fake_app = os.path.join(_TEST_TMP, "FakeAntigravity")
        with open(fake_app, "w", encoding="utf-8") as f:
            f.write("stub")
        with mock.patch.dict(os.environ, {"AGY_APP_PATH": fake_app}, clear=False):
            self.assertEqual(agy_launcher.find_antigravity_app(), fake_app)

        issue = agy_launcher._app_not_found_issue()
        self.assertEqual(issue.code, "APP_NOT_FOUND")
        self.assertTrue(issue.solutions_en)

    def test_diagnostic_report_writes_html_and_txt(self):
        pdir = os.path.join(_TEST_TMP, "report_dir")
        issue = agy_launcher._openssl_install_issue()
        results = [
            agy_launcher.CheckResult("Python 3.8+", True, "Python 3.12"),
            agy_launcher.CheckResult("OpenSSL", False, "Not found", issue),
        ]
        html_path = agy_launcher.write_diagnostic_report(results, primary_issue=issue, proxy_dir=pdir, lang="en")
        self.assertTrue(os.path.isfile(html_path))
        self.assertTrue(os.path.isfile(os.path.join(pdir, "last-error.txt")))
        with open(html_path, encoding="utf-8") as f:
            content = f.read()
        self.assertIn("How to fix", content)

        en_text = agy_launcher.format_issue_text(issue, lang="en")
        self.assertIn("Problem:", en_text)
        self.assertIn("How to fix:", en_text)


class TestProxyStartupAndPortConflict(unittest.TestCase):
    def test_start_proxy_if_needed_and_health_check(self):
        pdir = os.path.join(_TEST_TMP, "live_proxy_dir")
        port = _free_port()
        proxy_script = os.path.join(os.path.dirname(__file__), "agy_proxy.py")
        active_port, issue = agy_launcher.start_proxy_if_needed(
            proxy_script, preferred_port=port, proxy_dir=pdir, wait_timeout=8.0
        )
        try:
            self.assertIsNone(issue)
            self.assertIsNotNone(active_port)
            self.assertTrue(agy_launcher.is_proxy_healthy(active_port))
            ca_only, cert_file, ca_issue = agy_launcher._check_ca_files(pdir)
            self.assertIsNone(ca_issue)
            self.assertTrue(os.path.isfile(ca_only))
            self.assertTrue(os.path.isfile(cert_file))
        finally:
            pid_file = os.path.join(pdir, "proxy.pid")
            if os.path.isfile(pid_file):
                with open(pid_file, encoding="utf-8") as f:
                    pid = int(f.read().strip())
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass

    def test_port_conflict_reports_actionable_solution(self):
        pdir = os.path.join(_TEST_TMP, "conflict_dir")
        dummy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dummy.bind(("127.0.0.1", 0))
        dummy.listen(4)
        busy_port = dummy.getsockname()[1]
        try:
            # Patch FALLBACK_PORTS to empty/same busy port so all candidates are busy
            with mock.patch.object(agy_launcher, "FALLBACK_PORTS", (busy_port,)):
                port, issue = agy_launcher.start_proxy_if_needed(
                    os.path.join(os.path.dirname(__file__), "agy_proxy.py"),
                    preferred_port=busy_port,
                    proxy_dir=pdir,
                )
            self.assertIsNone(port)
            self.assertIsNotNone(issue)
            self.assertEqual(issue.code, "PORT_CONFLICT")
            self.assertTrue(issue.commands)
        finally:
            dummy.close()

    def test_one_click_missing_app_exits_nonzero_and_writes_report(self):
        pdir = os.path.join(_TEST_TMP, "missing_app_dir")
        with mock.patch.dict(os.environ, {"AGY_PROXY_DIR": pdir, "AGY_APP_PATH": ""}, clear=False), \
             mock.patch.object(agy_launcher, "find_antigravity_app", return_value=None):
            rc = agy_launcher.main(["--no-gui"])
        self.assertEqual(rc, 1)
        self.assertTrue(os.path.isfile(os.path.join(pdir, "diagnostic-report.html")))
        self.assertTrue(os.path.isfile(os.path.join(pdir, "last-error.txt")))


class TestAutoAttachWatcherAndConflicts(unittest.TestCase):
    def test_attached_pid_tracking(self):
        pdir = os.path.join(_TEST_TMP, "watch_pids")
        agy_launcher._record_attached_pids(pdir, [os.getpid()])
        self.assertTrue(agy_launcher.is_process_attached(os.getpid(), pdir))

    def test_watch_step_attaches_when_unattached_running(self):
        pdir = os.path.join(_TEST_TMP, "watch_step_dir")
        os.makedirs(os.path.join(pdir, "ca"), exist_ok=True)
        with open(os.path.join(pdir, "ca", "ca.pem"), "w", encoding="utf-8") as f:
            f.write("DUMMY-CA")
        with mock.patch.object(agy_launcher, "find_unattached_antigravity", return_value=[999999]), \
             mock.patch.object(agy_launcher, "start_proxy_if_needed", return_value=(8899, None)), \
             mock.patch.object(agy_launcher, "find_antigravity_app", return_value="/Applications/Antigravity.app"), \
             mock.patch.object(agy_launcher, "launch_antigravity_app", return_value=None) as m_launch:
            action, err = agy_launcher.watch_step(preferred_port=8899, proxy_dir=pdir, no_gui=True)
        self.assertTrue(action)
        self.assertIsNone(err)
        m_launch.assert_called_once()

    def test_watch_step_noop_when_already_attached(self):
        pdir = os.path.join(_TEST_TMP, "watch_noop_dir")
        with mock.patch.object(agy_launcher, "find_unattached_antigravity", return_value=[]):
            action, err = agy_launcher.watch_step(preferred_port=8899, proxy_dir=pdir, no_gui=True)
        self.assertIsNone(action)
        self.assertIsNone(err)

    def test_conflicting_ag_ls_proxy_detected(self):
        with mock.patch.dict(os.environ, {"AG_LS_PROXY": "http://127.0.0.1:53129"}, clear=False):
            res = agy_launcher.check_conflicting_unlockers()
        self.assertFalse(res.ok)
        self.assertEqual(res.issue.code, "CONFLICTING_PROXY")

    def test_run_watch_auto_saves_connected_account(self):
        import types
        pdir = os.path.join(_TEST_TMP, "watch_autosave_dir")
        args = types.SimpleNamespace(port=8899, lang="en", no_gui=True)
        with mock.patch.dict(os.environ, {"AGY_PROXY_DIR": pdir}, clear=False), \
             mock.patch.object(agy_launcher, "find_proxy_script", return_value=None), \
             mock.patch.object(agy_launcher, "watch_step", return_value=(None, None)), \
             mock.patch.object(agy_launcher, "_auto_save_connected_account") as m_autosave:
            rc = agy_launcher.run_watch(args, poll_interval=0.0, max_iterations=1, account_sync_interval=0.0)
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(m_autosave.call_count, 2)

    def test_builtin_vpn_upstream_check_skips_in_maintenance(self):
        pdir = os.path.join(_TEST_TMP, "maint_check_dir")
        with mock.patch.dict(os.environ, {"AGY_VPN_MAINTENANCE": "1"}, clear=False):
            self.assertIsNone(agy_launcher._builtin_vpn_upstream_check(pdir))

    def test_win32_find_unattached_recognizes_attached_tree_and_orphaned_child(self):
        pdir = os.path.join(_TEST_TMP, "win32_attach_tree")
        os.makedirs(pdir, exist_ok=True)
        # Stub/parent PID 1001 was recorded at launch; child 2002 spawned later,
        # plus an unrelated-ppid helper 3003 running alongside live attached 1001.
        with open(os.path.join(pdir, "attached.pids"), "w", encoding="utf-8") as f:
            f.write("1001\n")

        # Case 1: attached 1001 is still alive + new helper 3003 appeared -> should NOT relaunch
        with mock.patch.object(agy_launcher.sys, "platform", "win32"), \
             mock.patch.object(agy_launcher, "_pid_alive", return_value=True), \
             mock.patch.object(agy_launcher, "_list_win32_antigravity_pairs", return_value=[(1001, 500), (3003, 999)]):
            self.assertEqual(agy_launcher.find_unattached_antigravity(pdir), [])
            self.assertIn(3003, agy_launcher._read_attached_pids(pdir))

        # Case 2: stub 1001 exited, leaving child 2002 whose ppid is 1001 -> should NOT relaunch
        with open(os.path.join(pdir, "attached.pids"), "w", encoding="utf-8") as f:
            f.write("1001\n")
        with mock.patch.object(agy_launcher.sys, "platform", "win32"), \
             mock.patch.object(agy_launcher, "_pid_alive", side_effect=lambda p: p == 2002), \
             mock.patch.object(agy_launcher, "_list_win32_antigravity_pairs", return_value=[(2002, 1001)]):
            self.assertEqual(agy_launcher.find_unattached_antigravity(pdir), [])
            self.assertIn(2002, agy_launcher._read_attached_pids(pdir))

        # Case 3: genuinely unattached Antigravity 4004 -> should be detected
        with open(os.path.join(pdir, "attached.pids"), "w", encoding="utf-8") as f:
            f.write("1001\n")
        with mock.patch.object(agy_launcher.sys, "platform", "win32"), \
             mock.patch.object(agy_launcher, "_win32_process_has_proxy_env", return_value=False), \
             mock.patch.object(agy_launcher, "_list_win32_antigravity_pairs", return_value=[(4004, 500), (4005, 4004)]):
            self.assertEqual(agy_launcher.find_unattached_antigravity(pdir), [4004])

        # Case 4: attached.pids is empty/stale, but process env already has AGY_PROXY_ATTACHED=1 -> should NOT relaunch
        with open(os.path.join(pdir, "attached.pids"), "w", encoding="utf-8") as f:
            f.write("")
        with mock.patch.object(agy_launcher.sys, "platform", "win32"), \
             mock.patch.object(agy_launcher, "_pid_alive", return_value=True), \
             mock.patch.object(agy_launcher, "_win32_process_has_proxy_env", side_effect=lambda p: p == 5005), \
             mock.patch.object(agy_launcher, "_list_win32_antigravity_pairs", return_value=[(5005, 500), (5006, 5005)]):
            self.assertEqual(agy_launcher.find_unattached_antigravity(pdir), [])
            recorded = agy_launcher._read_attached_pids(pdir)
            self.assertIn(5005, recorded)
            self.assertIn(5006, recorded)

    @unittest.skipUnless(sys.platform == "win32", "Windows PEB env check only")
    def test_win32_process_has_proxy_env_reads_process_peb(self):
        base_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper() not in ("AGY_PROXY_ATTACHED", "HTTPS_PROXY", "HTTP_PROXY")
        }
        attached_env = dict(base_env, AGY_PROXY_ATTACHED="1")
        code = "import sys, time; sys.stdout.write('1\\n'); sys.stdout.flush(); time.sleep(5)"
        p_clean = subprocess.Popen(
            [sys.executable, "-c", code],
            env=base_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        p_attached = subprocess.Popen(
            [sys.executable, "-c", code],
            env=attached_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            p_clean.stdout.readline()
            p_attached.stdout.readline()
            self.assertFalse(agy_launcher._win32_process_has_proxy_env(p_clean.pid))
            self.assertTrue(agy_launcher._win32_process_has_proxy_env(p_attached.pid))
        finally:
            for p in (p_clean, p_attached):
                try:
                    if p.stdout:
                        p.stdout.close()
                except Exception:
                    pass
                try:
                    p.terminate()
                    p.wait(timeout=2)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass

    def test_run_watch_throttles_repeated_relaunches(self):
        import types
        pdir = os.path.join(_TEST_TMP, "watch_throttle_dir")
        args = types.SimpleNamespace(port=8899, lang="en", no_gui=True)
        # Advance 2s per monotonic() call (~6s per loop iteration, staying under 60s across 6 iterations)
        t_values = iter([float(i * 2) for i in range(1, 40)])
        with mock.patch.dict(os.environ, {"AGY_PROXY_DIR": pdir}, clear=False), \
             mock.patch.object(agy_launcher, "find_proxy_script", return_value=None), \
             mock.patch.object(agy_launcher, "watch_step", return_value=(True, None)) as m_step, \
             mock.patch.object(agy_launcher, "_auto_save_connected_account"), \
             mock.patch.object(agy_launcher.time, "monotonic", side_effect=lambda: next(t_values)):
            rc = agy_launcher.run_watch(args, poll_interval=0.0, max_iterations=6, account_sync_interval=999.0)
        self.assertEqual(rc, 0)
        self.assertEqual(m_step.call_count, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
