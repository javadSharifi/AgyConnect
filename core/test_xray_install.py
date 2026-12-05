#!/usr/bin/env python3
"""Regression tests for the Xray-core installer.

``proxy_http_request`` caps probe responses at 2 MiB.  The Xray release
archive is ~15-20 MB, so reusing that cap truncated the download and made
``zipfile`` raise ``BadZipFile: File is not a zip file``.  These tests lock
in the fix (full-body download) and the clearer error for HTML pages.
"""
import io
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import agy_checker  # noqa: E402


def _make_zip(member_name, raw_size):
    """Build an incompressible zip so it is definitely bigger than 2 MiB."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr(member_name, os.urandom(raw_size))
    return buf.getvalue()


class InstallXrayTests(unittest.TestCase):
    def setUp(self):
        self.pdir = tempfile.mkdtemp(prefix="agy_xray_test_")
        self.addCleanup(shutil.rmtree, self.pdir, True)
        self.exe = agy_checker._xray_exe_name()

    def _mock_request(self, body, content_type="application/zip", status=200):
        calls = []

        def fake_request(proxy_url, method, url, **kwargs):
            calls.append(dict(kwargs))
            return status, url, {"content-type": content_type}, body, 1

        return fake_request, calls

    def test_downloads_archive_larger_than_probe_cap(self):
        size = 5 * 1024 * 1024  # > 2 MiB default probe cap
        body = _make_zip(self.exe, size)
        fake, calls = self._mock_request(body)

        with mock.patch.object(agy_checker, "proxy_http_request", side_effect=fake):
            path = agy_checker.install_xray(pdir=self.pdir)

        self.assertTrue(os.path.isfile(path))
        self.assertEqual(os.path.getsize(path), size)
        # The binary download must explicitly opt out of the 2 MiB cap.
        self.assertGreaterEqual(len(calls), 1)
        self.assertIn("max_bytes", calls[0])
        self.assertIsNone(calls[0]["max_bytes"])

    def test_html_response_raises_clear_error(self):
        body = b"<!DOCTYPE html><html><body>blocked</body></html>"
        fake, _ = self._mock_request(body, content_type="text/html")

        with mock.patch.object(agy_checker, "proxy_http_request", side_effect=fake):
            with self.assertRaises(agy_checker.CheckerError) as ctx:
                agy_checker.install_xray(pdir=self.pdir)

        self.assertIn("not a ZIP archive", str(ctx.exception))

    def test_missing_binary_inside_zip_is_reported(self):
        body = _make_zip("something-else.bin", 1024)
        fake, _ = self._mock_request(body)

        with mock.patch.object(agy_checker, "proxy_http_request", side_effect=fake):
            with self.assertRaises(agy_checker.CheckerError) as ctx:
                agy_checker.install_xray(pdir=self.pdir)

        self.assertIn("not found inside", str(ctx.exception))

    def test_install_xray_falls_back_to_system_proxy_when_direct_fails(self):
        import json

        body = _make_zip(self.exe, 4096)
        calls = []
        asset = agy_checker._xray_release_asset()

        def fake(proxy_url, method, url, **kwargs):
            calls.append((url, proxy_url))
            if proxy_url is None:
                return None, url, {}, b"", 0
            if url.endswith(".zip"):
                return 200, url, {"content-type": "application/zip"}, body, 1
            if "api.github.com" in url:
                payload = json.dumps({
                    "assets": [{
                        "name": asset,
                        "browser_download_url": f"https://github.com/XTLS/Xray-core/releases/download/v1.0.0/{asset}",
                    }]
                }).encode("utf-8")
                return 200, url, {"content-type": "application/json"}, payload, 1
            return 404, url, {}, b"", 0

        with (
            mock.patch.object(agy_checker, "_detect_system_proxy_url", return_value="http://127.0.0.1:7890"),
            mock.patch.object(agy_checker, "proxy_http_request", side_effect=fake),
        ):
            path = agy_checker.install_xray(pdir=self.pdir)

        self.assertTrue(os.path.isfile(path))
        self.assertIn("http://127.0.0.1:7890", [c[1] for c in calls])

    def test_install_xray_locked_exe_raises_clear_error(self):
        body = _make_zip(self.exe, 4096)
        fake, _ = self._mock_request(body)

        with (
            mock.patch.object(agy_checker, "proxy_http_request", side_effect=fake),
            mock.patch.object(agy_checker.os, "replace", side_effect=PermissionError("WinError 32")),
        ):
            with self.assertRaises(agy_checker.CheckerError) as ctx:
                agy_checker.install_xray(pdir=self.pdir)

        self.assertIn("currently running or locked", str(ctx.exception))

    def test_load_input_text_strips_windows_quotes_on_file_path(self):
        sample = os.path.join(self.pdir, "my configs.txt")
        with open(sample, "w", encoding="utf-8") as fh:
            fh.write("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#n1\n")

        self.assertIn("1.2.3.4:443", agy_checker.load_input_text(f'"{sample}"'))
        self.assertIn("1.2.3.4:443", agy_checker.load_input_text(f"'{sample}'"))


if __name__ == "__main__":
    unittest.main()
