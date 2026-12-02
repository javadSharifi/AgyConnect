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
        self.assertTrue(res.issue.solutions_fa)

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
        self.assertTrue(issue.solutions_fa)

    def test_diagnostic_report_writes_html_and_txt(self):
        pdir = os.path.join(_TEST_TMP, "report_dir")
        issue = agy_launcher._openssl_install_issue()
        results = [
            agy_launcher.CheckResult("Python 3.8+", True, "Python 3.12"),
            agy_launcher.CheckResult("OpenSSL", False, "Not found", issue),
        ]
        html_path = agy_launcher.write_diagnostic_report(results, primary_issue=issue, proxy_dir=pdir, lang="fa")
        self.assertTrue(os.path.isfile(html_path))
        self.assertTrue(os.path.isfile(os.path.join(pdir, "last-error.txt")))
        with open(html_path, encoding="utf-8") as f:
            content = f.read()
        self.assertIn("How to fix", content)
        self.assertIn("راه‌حل", content)
        self.assertIn("fa-active", content)

        fa_text = agy_launcher.format_issue_text(issue, lang="fa")
        self.assertIn("مشکل:", fa_text)
        self.assertIn("راه‌حل:", fa_text)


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


if __name__ == "__main__":
    unittest.main(verbosity=2)
