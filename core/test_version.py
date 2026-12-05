#!/usr/bin/env python3
"""Tests for AgyConnect versioning and GitHub update checker."""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import agy_panel  # noqa: E402
import agy_version  # noqa: E402


class TestAgyVersion(unittest.TestCase):
    def test_parse_and_compare_versions(self):
        self.assertEqual(agy_version.parse_version("v1.2.3"), (1, 2, 3))
        self.assertTrue(agy_version.is_newer("v1.0.1", "1.0.0"))
        self.assertTrue(agy_version.is_newer("1.2.0", "1.1.9"))
        self.assertFalse(agy_version.is_newer("v1.0.0", "1.0.0"))
        self.assertFalse(agy_version.is_newer("0.9.9", "1.0.0"))

    def test_check_for_updates_detects_new_release_and_caches(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                agy_version,
                "_fetch_latest_from_github",
                return_value=("v9.9.9", "https://github.com/acme/AgyConnect/releases/tag/v9.9.9"),
            ) as fetch_mock:
                info = agy_version.check_for_updates(
                    pdir=tmp,
                    repo="acme/AgyConnect",
                    force=False,
                    kit_dir=tmp,
                )
                self.assertEqual(info["status"], "update_available")
                self.assertTrue(info["update_available"])
                self.assertEqual(info["latest"], "9.9.9")
                self.assertIn("https://github.com/acme/AgyConnect/releases/tag/v9.9.9", info["release_url"])
                self.assertTrue(info["update_cmd"])
                self.assertEqual(fetch_mock.call_count, 1)

                # Second call without force uses cache
                info2 = agy_version.check_for_updates(
                    pdir=tmp,
                    repo="acme/AgyConnect",
                    force=False,
                    kit_dir=tmp,
                )
                self.assertTrue(info2["update_available"])
                self.assertEqual(fetch_mock.call_count, 1)

    def test_panel_update_cli_prints_update_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_info = {
                "status": "update_available",
                "current": agy_version.VERSION,
                "latest": "2.0.0",
                "repo": "acme/AgyConnect",
                "release_url": "https://github.com/acme/AgyConnect/releases/tag/v2.0.0",
                "update_cmd": "git pull && bash Start-Linux.sh",
                "update_available": True,
                "error": "",
            }
            with mock.patch.object(agy_version, "check_for_updates", return_value=fake_info):
                with mock.patch.dict(os.environ, {"AGY_PROXY_DIR": tmp}):
                    rc = agy_panel.main(["update", "--repo", "acme/AgyConnect"])
                    self.assertEqual(rc, 0)

    def test_apply_update_zip_preserves_user_configs_and_syncs_pdir(self):
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AgyConnect-1.0.2/core/agy_version.py", 'VERSION = "1.0.2"\n')
            zf.writestr("AgyConnect-1.0.2/core/agy_panel.py", "# updated panel\n")
            zf.writestr("AgyConnect-1.0.2/configs.txt", "# default configs\n")
        zip_data = buf.getvalue()

        with tempfile.TemporaryDirectory() as kit_dir, tempfile.TemporaryDirectory() as pdir:
            os.makedirs(os.path.join(kit_dir, "core"), exist_ok=True)
            with open(os.path.join(kit_dir, "configs.txt"), "w", encoding="utf-8") as fh:
                fh.write("vless://user-kept\n")
            with open(os.path.join(pdir, "update_check.json"), "w", encoding="utf-8") as fh:
                fh.write("{}")

            with mock.patch.object(agy_version, "_download_bytes", return_value=zip_data):
                res = agy_version.apply_update(
                    pdir=pdir,
                    repo="acme/AgyConnect",
                    kit_dir=kit_dir,
                    tag="1.0.2",
                )
            self.assertTrue(res["ok"])
            self.assertEqual(res["method"], "zip")
            self.assertEqual(res["new_version"], "1.0.2")
            with open(os.path.join(kit_dir, "configs.txt"), "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "vless://user-kept\n")
            with open(os.path.join(pdir, "agy_panel.py"), "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "# updated panel\n")
            self.assertFalse(os.path.exists(os.path.join(pdir, "update_check.json")))

    def test_default_kit_dir_reads_kit_dir_txt_when_outside_repo(self):
        with tempfile.TemporaryDirectory() as td:
            kit_dir = os.path.join(td, "MyKit")
            pdir = os.path.join(td, "pdir")
            os.makedirs(os.path.join(kit_dir, "core"), exist_ok=True)
            os.makedirs(pdir, exist_ok=True)
            with open(os.path.join(kit_dir, "core", "agy_proxy.py"), "w", encoding="utf-8") as fh:
                fh.write("# marker\n")
            with open(os.path.join(pdir, "kit_dir.txt"), "w", encoding="utf-8") as fh:
                fh.write(kit_dir + "\n")

            fake_script = os.path.join(pdir, "agy_version.py")
            with mock.patch.dict(os.environ, {"AGY_KIT_DIR": ""}, clear=False), \
                 mock.patch.object(agy_version, "__file__", fake_script):
                self.assertEqual(agy_version._default_kit_dir(), kit_dir)

    def test_default_kit_dir_does_not_return_parent_config_dir_when_running_from_pdir(self):
        with tempfile.TemporaryDirectory() as td:
            pdir = os.path.join(td, "agy-proxy")
            os.makedirs(pdir, exist_ok=True)
            with open(os.path.join(pdir, "agy_proxy.py"), "w", encoding="utf-8") as fh:
                fh.write("# marker\n")
            fake_script = os.path.join(pdir, "agy_version.py")
            with mock.patch.dict(os.environ, {"AGY_KIT_DIR": ""}, clear=False), \
                 mock.patch.object(agy_version, "__file__", fake_script):
                self.assertEqual(agy_version._default_kit_dir(pdir=pdir), pdir)

    def test_resolve_update_proxy_uses_active_vpn_when_env_empty(self):
        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": ""}, clear=False), \
             mock.patch.object(agy_panel.agy_vpn, "get_active_proxy_url", return_value="http://127.0.0.1:10818"):
            self.assertEqual(agy_panel._resolve_update_proxy("/tmp/pdir"), "http://127.0.0.1:10818")
        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": "http://127.0.0.1:7890"}, clear=False):
            self.assertEqual(agy_panel._resolve_update_proxy("/tmp/pdir"), "http://127.0.0.1:7890")

    def test_apply_update_zip_normalizes_windows_script_crlf(self):
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AgyConnect-1.0.2/core/agy_version.py", 'VERSION = "1.0.2"\n')
            zf.writestr("AgyConnect-1.0.2/Start-Windows.bat", "@echo off\necho hi\n")
            zf.writestr("AgyConnect-1.0.2/core/agy.cmd", "@echo off\necho cmd\n")
            zf.writestr("AgyConnect-1.0.2/core/install.ps1", "param()\nWrite-Host ok\n")
        zip_data = buf.getvalue()

        with tempfile.TemporaryDirectory() as kit_dir, tempfile.TemporaryDirectory() as pdir:
            os.makedirs(os.path.join(kit_dir, "core"), exist_ok=True)
            with mock.patch.object(agy_version, "_download_bytes", return_value=zip_data):
                res = agy_version.apply_update(
                    pdir=pdir,
                    repo="acme/AgyConnect",
                    kit_dir=kit_dir,
                    tag="1.0.2",
                )
            self.assertTrue(res["ok"])
            for rel in ("Start-Windows.bat", os.path.join("core", "agy.cmd"), os.path.join("core", "install.ps1")):
                with open(os.path.join(kit_dir, rel), "rb") as fh:
                    raw = fh.read()
                self.assertIn(b"\r\n", raw, rel)
                self.assertNotIn(b"\n", raw.replace(b"\r\n", b""), rel)

    def test_safe_extract_zip_rejects_zip_slip(self):
        import io
        import zipfile

        for evil_name in ("../../evil.txt", "/tmp/evil_abs.txt"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr(evil_name, b"pwned")
            buf.seek(0)
            with tempfile.TemporaryDirectory() as td:
                dest = os.path.join(td, "out")
                os.makedirs(dest, exist_ok=True)
                with zipfile.ZipFile(buf, "r") as zf:
                    with self.assertRaises(ValueError):
                        agy_version._safe_extract_zip(zf, dest)
                self.assertFalse(os.path.exists(os.path.join(td, "evil.txt")))


if __name__ == "__main__":
    unittest.main()
