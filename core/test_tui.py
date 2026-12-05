#!/usr/bin/env python3
"""Headless UI/UX tests for AgyConnect Textual TUI and panel fallback logic."""
import asyncio
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

_CORE_DIR = os.path.dirname(os.path.abspath(__file__))
_VENDOR_DIR = os.path.join(_CORE_DIR, "vendor")
if os.path.isdir(_VENDOR_DIR) and _VENDOR_DIR not in sys.path:
    sys.path.insert(0, _VENDOR_DIR)

import agy_accounts
import agy_panel
import agy_vpn

try:
    import textual  # noqa: F401
    import agy_tui
    HAS_TEXTUAL = True
except ImportError:
    HAS_TEXTUAL = False


def _fake_status(proxy_on=True, vpn_on=False, servers=None, accounts=None):
    servers = servers or [
        {
            "name": "DE-Fast-1",
            "country_code": "DE",
            "ping_ms": 85,
            "speed_kbps": 12400.0,
            "protocol": "vless",
            "link": "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#DE-Fast-1",
        },
        {
            "name": "NL-Backup-2",
            "country_code": "NL",
            "ping_ms": 110,
            "speed_kbps": 6500.0,
            "protocol": "vmess",
            "link": "vmess://eyJhZGQiOiIyLjIuMi4yIn0=",
        },
    ]
    accounts = accounts if accounts is not None else [
        {"name": "work", "email": "work@example.com", "fingerprint_short": "abc123def456", "active": True},
        {"name": "personal", "email": "me@example.com", "fingerprint_short": "999888777666", "active": False},
    ]
    return {
        "proxy_running": proxy_on,
        "proxy_port": 8899,
        "service_enabled": False,
        "service_installed": False,
        "service_kind": "launchd",
        "ca_ready": True,
        "upstream_ok": True,
        "upstream_summary": "Built-in VPN [connected]: DE-Fast-1 (DE)" if vpn_on else "direct",
        "app_running": True,
        "app_attached": True,
        "active_account": {
            "signed_in": bool(accounts),
            "email": accounts[0]["email"] if accounts else "",
            "fingerprint": "abc123def456",
            "profile_name": accounts[0]["name"] if accounts else "",
        },
        "saved_accounts": accounts,
        "vpn_state": {
            "enabled": vpn_on,
            "active_index": 0,
            "servers": servers,
        },
        "vpn_runtime": {
            "status": "connected" if vpn_on else "off",
            "active_name": servers[0]["name"] if (vpn_on and servers) else "",
            "active_cc": servers[0]["country_code"] if (vpn_on and servers) else "",
            "active_speed_kbps": servers[0]["speed_kbps"] if (vpn_on and servers) else 0,
            "active_ping_ms": servers[0]["ping_ms"] if (vpn_on and servers) else 0,
            "switch_count": 0,
        },
    }


class TestPanelTuiRouting(unittest.TestCase):
    def test_classic_flag_and_env_disables_tui(self):
        with mock.patch("sys.stdin") as m_in, mock.patch("sys.stdout") as m_out:
            m_in.isatty.return_value = True
            m_out.isatty.return_value = True
            self.assertTrue(agy_panel._should_use_tui(classic=False))
            self.assertFalse(agy_panel._should_use_tui(classic=True))
            with mock.patch.dict(os.environ, {"AGY_CLASSIC_UI": "1"}):
                self.assertFalse(agy_panel._should_use_tui(classic=False))

    def test_mocked_prompt_forces_classic_fallback(self):
        with mock.patch("sys.stdin") as m_in, mock.patch("sys.stdout") as m_out, \
             mock.patch.object(agy_panel, "_prompt", return_value="0"):
            m_in.isatty.return_value = True
            m_out.isatty.return_value = True
            self.assertFalse(agy_panel._should_use_tui(classic=False))


@unittest.skipUnless(HAS_TEXTUAL, "Textual not installed in current Python interpreter")
class TestAgyConnectTUI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agy_tui_test_")
        self.pdir = os.path.join(self.tmp, ".config", "agy-proxy")
        os.makedirs(self.pdir, exist_ok=True)
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": self.tmp,
                "AGY_HOME": self.tmp,
                "AGY_PROXY_DIR": self.pdir,
                "AGY_VPN_MAINTENANCE": "0",
            },
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_tui_nav_topbar_dashboard_accounts_and_modals(self):
        st = _fake_status(proxy_on=True, vpn_on=True)
        doc = {"ok": True, "conflict": False, "saved_count": 2, "unique_emails": ["work@example.com"]}

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed"), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value=doc), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value={"update_available": True, "latest": "9.9.9"}), \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.2.3.4", "country_code": "DE"}, "google_ms": 40}), \
                 mock.patch.object(agy_vpn, "switch_vpn_server", return_value=(True, "Switched to #2", {})) as m_sw_vpn, \
                 mock.patch.object(agy_accounts, "switch_account", return_value={"profile": {"name": "work", "email": "work@example.com"}}) as m_sw_acc, \
                 mock.patch("webbrowser.open", return_value=True) as m_wb:
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                self.assertTrue(app.ALLOW_SELECT)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.2)

                    # Top bar status, community buttons & blinking update pill rendered
                    pill_txt = str(app.query_one("#status-pill").render())
                    self.assertIn("ONLINE", pill_txt)
                    up_btn = app.query_one("#update-pill")
                    self.assertFalse(up_btn.has_class("hidden"))
                    was_blink = up_btn.has_class("blink-on")
                    app._tick_update_blink()
                    self.assertNotEqual(up_btn.has_class("blink-on"), was_blink)

                    # Top bar Telegram & GitHub Star buttons open links
                    await pilot.click("#btn-top-tg")
                    await pilot.click("#btn-top-gh")
                    self.assertEqual(m_wb.call_count, 2)

                    # Nav bar shows live badges
                    self.assertIn("ON", str(app.query_one("#nav-vpn").label))
                    self.assertIn("2", str(app.query_one("#nav-accounts").label))

                    # Dashboard cards, Quick VPN Power Circle & Quick Account Switcher side-by-side
                    proxy_body = str(app.query_one("#card-proxy-body").render())
                    vpn_body = str(app.query_one("#card-vpn-body").render())
                    acc_body = str(app.query_one("#card-account-body").render())
                    self.assertIn("ACTIVE", proxy_body)
                    self.assertIn("DE-Fast-1", vpn_body)
                    self.assertIn("work@example.com", acc_body)
                    self.assertEqual(app.query_one("#dash-acc-table").row_count, 2)

                    vpn_box = app.query_one("#dash-vpn-box")
                    acc_box = app.query_one("#dash-account-box")
                    self.assertLess(vpn_box.region.x, acc_box.region.x)
                    pwr_btn = app.query_one("#btn-dash-vpn-power")
                    self.assertTrue(pwr_btn.has_class("vpn-on"))

                    # Dashboard Quick VPN Sub / Manual button opens Paste modal
                    await pilot.click("#btn-dash-vpn-paste")
                    await pilot.pause(0.1)
                    self.assertIsInstance(app.screen, agy_tui.PasteConfigsModal)
                    await pilot.press("escape")
                    await pilot.pause(0.1)

                    # Verify removed buttons and icon-only Quick Account Switcher buttons
                    self.assertEqual(len(app.query("#btn-dash-autofix")), 0)
                    self.assertEqual(len(app.query("#btn-vpn-next")), 0)
                    self.assertEqual(str(app.query_one("#btn-dash-acc-add").label), "+")
                    self.assertEqual(str(app.query_one("#btn-dash-acc-switch").label), "⇄")

                    # Switch account right from Dashboard Quick Account Switcher
                    await pilot.click("#btn-dash-acc-switch")
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    m_sw_acc.assert_called()

                    # Switch to VPN tab via prominent nav button
                    await pilot.click("#nav-vpn")
                    await pilot.pause(0.1)
                    self.assertEqual(app.active_tab, "tab-vpn")
                    vpn_tbl = app.query_one("#vpn-table")
                    self.assertEqual(vpn_tbl.row_count, 2)

                    # Open Paste modal and cancel with Escape
                    await pilot.click("#btn-scan-paste")
                    await pilot.pause(0.1)
                    self.assertIsInstance(app.screen, agy_tui.PasteConfigsModal)
                    await pilot.press("escape")
                    await pilot.pause(0.1)

                    # Open Settings modal and cancel
                    await pilot.click("#btn-scan-settings")
                    await pilot.pause(0.1)
                    self.assertIsInstance(app.screen, agy_tui.ScannerSettingsModal)
                    await pilot.press("escape")
                    await pilot.pause(0.1)

                    # Switch server worker
                    app._switch_pool_server_worker(1)
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    m_sw_vpn.assert_called()

                    # Switch to Accounts tab via hotkey '3' even after button focus
                    app.query_one("#btn-scan-settings").focus()
                    await pilot.press("3")
                    await pilot.pause(0.1)
                    self.assertEqual(app.active_tab, "tab-accounts")
                    self.assertEqual(app.query_one("#acc-table").row_count, 2)

                    # Switch to Diagnostics tab via hotkey '4'
                    await pilot.press("4")
                    await pilot.pause(0.1)
                    self.assertEqual(app.active_tab, "tab-diag")
                    diag_sys = str(app.query_one("#diag-sys-body").render())
                    self.assertIn("8899", diag_sys)
                    # Verify Diagnostics boxes are stacked vertically (not side-by-side)
                    diag_boxes = list(app.query("#diag-grid > .panel-box"))
                    self.assertEqual(len(diag_boxes), 2)
                    self.assertGreater(diag_boxes[1].region.y, diag_boxes[0].region.y)

                    # Clicking Update opens ConfirmModal on main thread without RuntimeError
                    await pilot.click("#btn-diag-update")
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    self.assertIsInstance(app.screen, agy_tui.ConfirmModal)
                    await pilot.press("escape")
                    await pilot.pause(0.1)

                    # Verify Skip button was removed from startup gate
                    self.assertEqual(len(app.query("#btn-skip-startup")), 0)

                    # Responsive narrow terminal switches cards & bottom grid to compact
                    await pilot.resize_terminal(80, 30)
                    await pilot.pause(0.1)
                    self.assertTrue(app.query_one("#cards-row").has_class("compact"))
                    self.assertTrue(app.query_one("#dash-bottom-grid").has_class("compact"))

        asyncio.run(_run())

    def test_startup_gate_blocks_dashboard_until_done_then_autohides(self):
        st = _fake_status(proxy_on=True, vpn_on=False)
        doc = {"ok": True, "conflict": False, "saved_count": 1, "unique_emails": ["work@example.com"]}
        blocked_ip = {
            "ok": False,
            "geo": {"ip": "5.6.7.8", "country_code": "IR"},
            "antigravity_status": "blocked",
            "antigravity_error": "HTTP 403",
            "warnings": ["Restricted country"],
        }

        async def _run():
            with mock.patch.object(agy_vpn, "disable_if_previous_boot"), \
                 mock.patch.object(agy_panel.agy_launcher, "run_diagnostics", return_value=[]), \
                 mock.patch.object(agy_panel, "enable_proxy_service", return_value=(True, "Proxy active", 8899)), \
                 mock.patch.object(agy_panel.agy_launcher, "_list_antigravity_pids", return_value=[123]), \
                 mock.patch.object(agy_panel.agy_launcher, "is_process_attached", return_value=True), \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value=blocked_ip), \
                 mock.patch.object(agy_vpn, "quick_verify_saved_pool", return_value={"checked": 2, "kept": 2}), \
                 mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed"), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value=doc), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None):
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=False)
                async with app.run_test(size=(120, 42)) as pilot:
                    # Initially startup gate is visible and main app shell is hidden
                    self.assertFalse(app.query_one("#startup-gate").has_class("hidden"))
                    self.assertTrue(app.query_one("#app-shell").has_class("hidden"))

                    await app.workers.wait_for_complete()
                    await pilot.pause(0.2)

                    # Once startup finishes, startup gate auto-hides and dashboard shell appears
                    self.assertTrue(app.query_one("#startup-gate").has_class("hidden"))
                    self.assertFalse(app.query_one("#app-shell").has_class("hidden"))
                    steps_txt = str(app.query_one("#startup-steps-text").render())
                    self.assertIn("Proxy active", steps_txt)
                    self.assertFalse(app.query_one("#autofix-banner").has_class("hidden"))
                    pill_txt = str(app.query_one("#status-pill").render())
                    self.assertIn("NEEDS VPN", pill_txt)

        asyncio.run(_run())

    def test_scan_pipeline_populates_scan_results_table(self):
        st = _fake_status(proxy_on=True, vpn_on=False)
        doc = {"ok": True, "conflict": False, "saved_count": 0, "unique_emails": []}
        fake_res = agy_panel.agy_checker.ConfigResult(
            index=1,
            name="DE-Clean-Node",
            protocol="vless",
            link="vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#DE-Clean-Node",
            status="ok",
            ms=72,
            ip="1.2.3.4",
            country_code="DE",
            antigravity="ok",
            gemini="ok",
        )
        fake_res.speed_kbps = 9500.0

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed"), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value=doc), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None), \
                 mock.patch.object(agy_panel.agy_checker, "find_xray_binary", return_value="/usr/bin/xray"), \
                 mock.patch.object(agy_panel.agy_checker, "scan_configs", return_value=[fake_res]), \
                 mock.patch.object(agy_vpn, "apply_speed_test_to_results", return_value=[fake_res]):
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    await pilot.press("2")
                    await pilot.pause(0.1)
                    app._scan_and_optionally_connect(
                        raw_text=fake_res.link,
                        connect_after=False,
                        label="test",
                    )
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.2)
                    self.assertEqual(app.vpn_table_mode, "scan")
                    self.assertEqual(app.query_one("#vpn-table").row_count, 1)
                    self.assertTrue(os.path.isfile(os.path.join(self.pdir, "healthy_configs.txt")))

        asyncio.run(_run())

    def test_scan_connect_after_caps_to_top_5_and_connects(self):
        st = _fake_status(proxy_on=True, vpn_on=False)
        doc = {"ok": True, "conflict": False, "saved_count": 0, "unique_emails": []}
        fake_results = []
        for idx in range(7):
            r = agy_panel.agy_checker.ConfigResult(
                index=idx + 1,
                name=f"Node-{idx + 1}",
                protocol="vless",
                link=f"vless://11111111-1111-1111-1111-11111111111{idx}@1.2.3.{idx + 1}:443#Node-{idx + 1}",
                status="ok",
                ms=50 + idx * 10,
                ip=f"1.2.3.{idx + 1}",
                country_code="DE",
                antigravity="ok",
                gemini="ok",
            )
            r.speed_kbps = 10000.0 - idx * 500
            fake_results.append(r)

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed"), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value=doc), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None), \
                 mock.patch.object(agy_panel.agy_checker, "find_xray_binary", return_value="/usr/bin/xray"), \
                 mock.patch.object(agy_panel.agy_checker, "scan_configs", return_value=fake_results), \
                 mock.patch.object(agy_vpn, "apply_speed_test_to_results", return_value=fake_results), \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.2.3.1", "country_code": "DE"}, "google_ms": 50}), \
                 mock.patch.object(agy_vpn, "activate_vpn_pool", return_value=(True, "Connected #1", {})) as m_act:
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    app._scan_and_optionally_connect(
                        raw_text="\n".join(r.link for r in fake_results),
                        connect_after=True,
                        label="test-top5",
                    )
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    m_act.assert_called_once()
                    ranked_arg = m_act.call_args[0][0]
                    self.assertEqual(len(ranked_arg), 5)
                    self.assertEqual(ranked_arg[0]["name"], "Node-1")

        asyncio.run(_run())

    def test_free_top5_uses_fast_mode_and_browser_error_falls_back(self):
        st = _fake_status(proxy_on=True, vpn_on=False)
        doc = {"ok": True, "conflict": False, "saved_count": 0, "unique_emails": []}
        fake_res = agy_panel.agy_checker.ConfigResult(
            index=1,
            name="DE-Fast",
            protocol="vless",
            link="vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#DE-Fast",
            status="ok",
            ms=60,
            ip="1.2.3.4",
            country_code="DE",
            antigravity="ok",
            gemini="ok",
        )
        fake_res.speed_kbps = 8000.0

        def _fake_scan(*args, **kwargs):
            if kwargs.get("mode") == "browser":
                raise agy_panel.agy_browser_region.BrowserRegionError(
                    "Saved Google browser session expired. Run 'browser-login' to sign in again."
                )
            return [fake_res]

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed"), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value=doc), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None), \
                 mock.patch.object(agy_panel.agy_checker, "find_xray_binary", return_value="/usr/bin/xray"), \
                 mock.patch.object(agy_panel.agy_browser_region, "has_browser_session", return_value=True), \
                 mock.patch.object(agy_panel.agy_checker, "scan_configs", side_effect=_fake_scan) as m_scan, \
                 mock.patch.object(agy_vpn, "apply_speed_test_to_results", return_value=[fake_res]), \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.2.3.4", "country_code": "DE"}, "google_ms": 60}), \
                 mock.patch.object(agy_vpn, "activate_vpn_pool", return_value=(True, "Connected", {})):
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)

                    # 1. connect_after=True (Free Top 5) directly uses fast mode even when browser session exists
                    app._scan_and_optionally_connect(raw_text=fake_res.link, connect_after=True, label="free")
                    await app.workers.wait_for_complete()
                    self.assertEqual(m_scan.call_args.kwargs["mode"], "fast")

                    # 2. connect_after=False falls back from expired browser session to fast mode cleanly
                    m_scan.reset_mock()
                    app._scan_and_optionally_connect(raw_text=fake_res.link, connect_after=False, label="manual")
                    await app.workers.wait_for_complete()
                    modes_called = [c.kwargs["mode"] for c in m_scan.call_args_list]
                    self.assertEqual(modes_called, ["browser", "fast"])
                    self.assertEqual(len(app.last_scan_results), 1)

        asyncio.run(_run())

    def test_responsive_no_overflow_and_scroll_hints(self):
        st = _fake_status(proxy_on=True, vpn_on=True)
        doc = {"ok": True, "conflict": False, "saved_count": 2, "unique_emails": ["work@example.com"]}

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed"), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value=doc), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value={"update_available": True, "latest": "9.9.9"}):
                for size in ((80, 24), (120, 40)):
                    w, h = size
                    app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                    async with app.run_test(size=size) as pilot:
                        await app.workers.wait_for_complete()
                        await pilot.pause(0.15)
                        for tab in ("tab-dashboard", "tab-vpn", "tab-accounts", "tab-diag"):
                            app.action_switch_tab(tab)
                            await pilot.pause(0.1)
                            for widget in app.screen.query("*"):
                                r = widget.region
                                if r.width == 0 and r.height == 0:
                                    continue
                                self.assertGreaterEqual(r.x, 0, f"{size} {tab} {widget.id or type(widget).__name__} x<0")
                                self.assertLessEqual(r.right, w, f"{size} {tab} {widget.id or type(widget).__name__} right>{w}: {r}")

                        app.action_switch_tab("tab-dashboard")
                        await pilot.pause(0.1)
                        vs = app._active_scroller()
                        hint = app.query_one("#scroll-hint-bar")
                        self.assertGreater(vs.max_scroll_y, 0)
                        self.assertFalse(hint.has_class("hidden"))
                        self.assertIn("More content below", str(hint.render()))
                        await pilot.press("pagedown")
                        await pilot.pause(0.1)
                        self.assertGreater(vs.scroll_y, 0)

                        if size == (80, 24):
                            app.push_screen(agy_tui.ScannerSettingsModal(app.scanner_cfg, self.pdir))
                            await pilot.pause(0.15)
                            box = app.screen.query_one(".modal-box")
                            mhint = app.screen.query_one(".modal-scroll-hint")
                            cancel_btn = app.screen.query_one("#btn-cancel")
                            save_btn = app.screen.query_one("#btn-save")
                            self.assertFalse(mhint.has_class("hidden"))
                            self.assertIn("More options below", str(mhint.render()))
                            self.assertLessEqual(cancel_btn.region.bottom, box.region.bottom)
                            self.assertLessEqual(save_btn.region.bottom, box.region.bottom)
                            self.assertLessEqual(box.region.bottom, h)
                            await pilot.press("escape")
                            await pilot.pause(0.05)

        asyncio.run(_run())

    def test_maintenance_mode_ui_large_paste_and_refresh_health_verdict(self):
        st = _fake_status(proxy_on=True, vpn_on=False)
        doc = {"ok": True, "conflict": False, "saved_count": 1, "unique_emails": ["work@example.com"]}
        cfg_file = os.path.join(self.pdir, "configs.txt")
        with open(cfg_file, "w", encoding="utf-8") as f:
            f.write("socks5://127.0.0.1:1080#file-node\n")
        fake_res = agy_panel.agy_checker.ConfigResult(
            index=1,
            name="file-node",
            protocol="socks5",
            link="socks5://127.0.0.1:1080#file-node",
            status="ok",
            ms=45,
            ip="1.2.3.4",
            country_code="DE",
            antigravity="ok",
            gemini="ok",
        )
        good_ip = {
            "ok": True,
            "proxy_used": "direct",
            "geo": {"ip": "9.8.7.6", "country_code": "NL"},
            "google_ms": 55,
            "warnings": [],
        }
        bad_ip = {
            "ok": False,
            "proxy_used": "direct",
            "geo": {"ip": "5.5.5.5", "country_code": "IR"},
            "antigravity_status": "blocked",
            "antigravity_error": "cloudcode-pa: HTTP 403",
            "warnings": ["Restricted country"],
        }

        async def _run():
            with mock.patch.dict(os.environ, {"AGY_VPN_MAINTENANCE": "1"}), \
                 mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed"), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value=doc), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None), \
                 mock.patch.object(agy_panel.agy_checker, "find_xray_binary", return_value="/usr/bin/xray"), \
                 mock.patch.object(agy_panel.agy_checker, "scan_configs", return_value=[fake_res]) as m_scan, \
                 mock.patch.object(agy_vpn, "apply_speed_test_to_results", return_value=[fake_res]), \
                 mock.patch.object(agy_panel, "check_ip_deep", side_effect=[bad_ip, good_ip]) as m_ip:
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.15)

                    # Maintenance mode disables VPN buttons & shows English maintenance banner
                    self.assertFalse(app.query_one("#dash-maint-banner").has_class("hidden"))
                    self.assertTrue(app.query_one("#btn-dash-vpn-power", agy_tui.Button).disabled)
                    self.assertIn("Under Maintenance", str(app.query_one("#dash-maint-banner").render()))

                    # Refresh 1 -> NOT GOOD verdict
                    app.action_refresh_all()
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.15)
                    self.assertEqual(app.health_verdict["state"], "err")
                    self.assertIn("NOT GOOD", app.health_verdict["text"])
                    self.assertIn("NEEDS VPN", str(app.query_one("#status-pill").render()))

                    # Refresh 2 (e.g. after user switched external VPN) -> GOOD verdict
                    app.action_refresh_all()
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.15)
                    self.assertEqual(m_ip.call_count, 2)
                    self.assertEqual(app.health_verdict["state"], "ok")
                    self.assertIn("GOOD", app.health_verdict["text"])
                    self.assertIn("VPN GOOD", str(app.query_one("#status-pill").render()))

                    # Tab 2 shows Under Maintenance & dedicated Test configs.txt button
                    app.action_switch_tab("tab-vpn")
                    await pilot.pause(0.1)
                    self.assertTrue(app.query_one("#btn-vpn-toggle", agy_tui.Button).disabled)
                    await pilot.click("#btn-scan-file")
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.15)
                    m_scan.assert_called_once()
                    self.assertEqual(app.vpn_table_mode, "scan")
                    self.assertEqual(app.query_one("#vpn-table").row_count, 1)

                    # Large paste in SafePasteArea is buffered without hanging/crashing
                    from textual import events
                    app._open_paste_modal()
                    await pilot.pause(0.1)
                    self.assertIsInstance(app.screen, agy_tui.PasteConfigsModal)
                    area = app.screen.query_one("#paste-area", agy_tui.SafePasteArea)
                    huge_list = ("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#node\n") * 400
                    await area._on_paste(events.Paste(huge_list))
                    self.assertEqual(area.get_full_text(), huge_list)
                    self.assertLess(len(area.text), len(huge_list))
                    await pilot.press("escape")
                    await pilot.pause(0.05)

        asyncio.run(_run())

    def test_tui_poll_account_autosave_updates_views_and_notifies(self):
        st_before = _fake_status(proxy_on=True, vpn_on=False, accounts=[
            {"name": "work", "email": "work@example.com", "fingerprint_short": "abc123def456", "active": True},
        ])
        st_after = _fake_status(proxy_on=True, vpn_on=False, accounts=[
            {"name": "work", "email": "work@example.com", "fingerprint_short": "abc123def456", "active": False},
            {"name": "newuser", "email": "newuser@example.com", "fingerprint_short": "111222333444", "active": True},
        ])
        doc = {"ok": True, "conflict": False, "saved_count": 2, "unique_emails": ["work@example.com", "newuser@example.com"]}

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", side_effect=[st_before, st_after]), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed", side_effect=[None, {"action": "saved", "profile_name": "newuser", "email": "newuser@example.com"}]), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value=doc), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None):
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    self.assertEqual(app.query_one("#acc-table").row_count, 1)

                    app._poll_account_autosave()
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    self.assertEqual(app.query_one("#acc-table").row_count, 2)
                    self.assertIn("2", str(app.query_one("#nav-accounts").label))

        asyncio.run(_run())

    def test_launch_antigravity_button_triggers_launcher(self):
        st_stopped = _fake_status(proxy_on=True, vpn_on=False)
        st_stopped["app_running"] = False
        st_stopped["app_attached"] = False
        st_running = _fake_status(proxy_on=True, vpn_on=False)

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", side_effect=[st_stopped, st_running]), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed", return_value=None), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value={"ok": True, "conflict": False}), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None), \
                 mock.patch.object(
                     agy_panel,
                     "launch_antigravity_with_proxy",
                     return_value=(True, "Antigravity launched with proxy (127.0.0.1:8899)."),
                 ) as m_launch:
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    lbtn = app.query_one("#btn-dash-launch", agy_tui.Button)
                    self.assertIn("Launch Antigravity", str(lbtn.label))

                    await pilot.click("#btn-dash-launch")
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    m_launch.assert_called_once_with(8899, pdir=self.pdir)
                    self.assertIn("Relaunch Antigravity", str(lbtn.label))

        asyncio.run(_run())

    def test_launch_antigravity_with_proxy_helper(self):
        with mock.patch.object(agy_panel.agy_launcher, "find_antigravity_app", return_value=None):
            ok, msg = agy_panel.launch_antigravity_with_proxy(8899, pdir=self.pdir)
            self.assertFalse(ok)
            self.assertIn("not found", msg.lower())

        with mock.patch.object(agy_panel.agy_launcher, "find_antigravity_app", return_value="/fake/Antigravity"), \
             mock.patch.object(agy_panel.agy_launcher, "_list_antigravity_pids", return_value=[]), \
             mock.patch.object(agy_panel.agy_launcher, "run_diagnostics", return_value=[]), \
             mock.patch.object(agy_panel, "enable_proxy_service", return_value=(True, "ok", 8899)), \
             mock.patch.object(agy_panel.agy_launcher, "run_one_click", return_value=0) as m_one:
            ok, msg = agy_panel.launch_antigravity_with_proxy(8899, pdir=self.pdir)
            self.assertTrue(ok)
            self.assertIn("launched", msg.lower())
            m_one.assert_called_once()

    def test_tui_apply_update_exits_with_restart_sentinel_and_run_tui_reexecs(self):
        st = _fake_status()

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed", return_value=None), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value={"ok": True, "conflict": False}), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value={"update_available": True, "latest": "9.9.9"}), \
                 mock.patch.object(agy_panel.agy_version, "apply_update", return_value={"ok": True, "method": "zip", "new_version": "9.9.9", "message": "Updated AgyConnect to v9.9.9 via zip."}) as m_apply:
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    await pilot.click("#update-pill")
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    self.assertIsInstance(app.screen, agy_tui.ConfirmModal)
                    await pilot.click("#btn-ok")
                    await app.workers.wait_for_complete()
                    await pilot.pause(1.0)
                    m_apply.assert_called_once()
                    self.assertEqual(app.return_value, agy_tui._RESTART_SENTINEL)

        asyncio.run(_run())

        fake_app = mock.MagicMock()
        fake_app.run.return_value = agy_tui._RESTART_SENTINEL
        with mock.patch.object(agy_tui, "AgyConnectTUI", return_value=fake_app), \
             mock.patch.object(agy_panel.agy_vpn, "load_vpn_state", return_value={"enabled": True}), \
             mock.patch.object(agy_panel.agy_vpn, "disable_builtin_vpn") as m_dis_vpn, \
             mock.patch.object(agy_panel, "disable_proxy_service") as m_dis_px, \
             mock.patch.object(agy_panel, "_reexec_current_process") as m_reexec:
            rc = agy_tui.run_tui(preferred_port=8899, pdir=self.pdir, skip_startup=True)
            self.assertEqual(rc, 0)
            m_dis_vpn.assert_called_once_with(pdir=self.pdir, preferred_port=8899)
            m_dis_px.assert_called_once_with(8899, pdir=self.pdir)
            m_reexec.assert_called_once_with(extra_env={"AGY_RESTORE_VPN_ON_RESTART": "1"})

    def test_startup_restores_builtin_vpn_when_restart_env_set(self):
        st = _fake_status()

        async def _run():
            with mock.patch.dict(os.environ, {"AGY_RESTORE_VPN_ON_RESTART": "1"}, clear=False), \
                 mock.patch.object(agy_panel.agy_vpn, "maintenance_mode", return_value=False), \
                 mock.patch.object(agy_panel.agy_vpn, "disable_if_previous_boot", return_value=False), \
                 mock.patch.object(agy_panel.agy_launcher, "run_diagnostics", return_value=[]), \
                 mock.patch.object(agy_panel, "enable_proxy_service", return_value=(True, "ok", 8899)), \
                 mock.patch.object(agy_panel.agy_launcher, "_list_antigravity_pids", return_value=[]), \
                 mock.patch.object(agy_panel.agy_vpn, "load_vpn_state", return_value={"enabled": False, "active_index": 1, "servers": [{"name": "s1"}, {"name": "s2"}]}), \
                 mock.patch.object(agy_panel.agy_vpn, "switch_vpn_server", return_value=(True, "ok", {})) as m_sw, \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.2.3.4", "country_code": "DE"}}), \
                 mock.patch.object(agy_panel, "_auto_save_active_if_needed", return_value=None), \
                 mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value={"ok": True, "conflict": False}), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None):
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=False)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.6)
                    m_sw.assert_called_once_with(1, pdir=self.pdir, preferred_port=8899)
                    self.assertNotIn("AGY_RESTORE_VPN_ON_RESTART", os.environ)

        asyncio.run(_run())

    def test_star_prompt_timing_and_one_time_persistence(self):
        t0 = 1_700_000_000.0
        # First seen -> records timestamp, does not show yet
        self.assertFalse(agy_tui._should_show_star_prompt(self.pdir, now=t0))
        # After 1 day -> still False
        self.assertFalse(agy_tui._should_show_star_prompt(self.pdir, now=t0 + 86400))
        # After 2 days -> True
        self.assertTrue(agy_tui._should_show_star_prompt(self.pdir, now=t0 + 2 * 86400))
        # Once completed -> never shows again
        agy_tui._mark_star_prompt_completed(self.pdir, action="starred")
        self.assertFalse(agy_tui._should_show_star_prompt(self.pdir, now=t0 + 10 * 86400))

    def test_star_prompt_modal_blocks_cancel_and_confirms_already_starred(self):
        st = _fake_status()
        # Seed star_prompt.json 3 days in the past
        agy_tui._save_star_prompt_state(
            self.pdir,
            {"first_seen_at": 1_000_000.0, "completed": False},
        )

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value={"ok": True, "conflict": False}), \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.2.3.4", "country_code": "DE"}}), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None):
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.35)
                    self.assertIsInstance(app.screen, agy_tui.StarSupportModal)

                    # Clicking X, Cancel, or pressing Escape dismisses the modal cleanly
                    await pilot.click("#btn-star-x")
                    await pilot.pause(0.1)
                    self.assertNotIsInstance(app.screen, agy_tui.StarSupportModal)
                    self.assertFalse(agy_tui._should_show_star_prompt(self.pdir))

        asyncio.run(_run())

    def test_star_prompt_modal_already_starred_confirms_and_persists(self):
        st = _fake_status()
        agy_tui._save_star_prompt_state(
            self.pdir,
            {"first_seen_at": 1_000_000.0, "completed": False},
        )

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value={"ok": True, "conflict": False}), \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.2.3.4", "country_code": "DE"}}), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None):
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.35)
                    self.assertIsInstance(app.screen, agy_tui.StarSupportModal)

                    # First click on "I Already Starred" asks "Are you suuure????" and stays open
                    await pilot.click("#btn-star-already")
                    await pilot.pause(0.15)
                    self.assertIsInstance(app.screen, agy_tui.StarSupportModal)
                    reaction2 = str(app.screen.query_one("#star-reaction").render())
                    self.assertIn("Are you suuure????", reaction2)

                    # Second click confirms and closes, persisting completion forever
                    await pilot.click("#btn-star-already")
                    await pilot.pause(0.25)
                    self.assertNotIsInstance(app.screen, agy_tui.StarSupportModal)
                    self.assertFalse(agy_tui._should_show_star_prompt(self.pdir))

        asyncio.run(_run())

    def test_star_prompt_modal_give_star_opens_repo_and_persists(self):
        st = _fake_status()
        agy_tui._save_star_prompt_state(
            self.pdir,
            {"first_seen_at": 1_000_000.0, "completed": False},
        )

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value={"ok": True, "conflict": False}), \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.2.3.4", "country_code": "DE"}}), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None), \
                 mock.patch.object(agy_tui.webbrowser, "open", return_value=True) as m_open:
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.35)
                    self.assertIsInstance(app.screen, agy_tui.StarSupportModal)
                    await pilot.click("#btn-star-go")
                    await pilot.pause(0.1)
                    m_open.assert_called_once()
                    self.assertNotIsInstance(app.screen, agy_tui.StarSupportModal)
                    saved = agy_tui._load_star_prompt_state(self.pdir)
                    self.assertTrue(saved.get("completed"))
                    self.assertEqual(saved.get("action"), "starred")

        asyncio.run(_run())

    def test_tiny_terminal_does_not_crash(self):
        st = _fake_status()
        doc = {"ok": True, "conflict": False, "saved_count": 1, "unique_emails": ["work@example.com"]}

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value=doc), \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.2.3.4", "country_code": "DE"}}), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None):
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(10, 10)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    self.assertTrue(app.screen.has_class("too-small"))

                    await pilot.resize_terminal(4, 4)
                    await pilot.pause(0.1)
                    self.assertTrue(app.screen.has_class("too-small"))

                    await pilot.resize_terminal(100, 35)
                    await pilot.pause(0.1)
                    self.assertFalse(app.screen.has_class("too-small"))

                    # Also verify an open modal survives shrinking to tiny sizes
                    app.push_screen(agy_tui.ConfirmModal("Test", "Body"))
                    await pilot.pause(0.1)
                    self.assertIsInstance(app.screen, agy_tui.ConfirmModal)
                    await pilot.resize_terminal(8, 8)
                    await pilot.pause(0.1)
                    self.assertTrue(app.screen.has_class("too-small"))
                    await pilot.resize_terminal(100, 35)
                    await pilot.pause(0.1)
                    self.assertFalse(app.screen.has_class("too-small"))

        asyncio.run(_run())

    def test_free_repo_toast_shown_once_and_vpn_note_toggles(self):
        st_free = _fake_status(proxy_on=True, vpn_on=True)
        st_free["vpn_state"]["config_source"] = "free"
        st_custom = _fake_status(proxy_on=True, vpn_on=True)
        st_custom["vpn_state"]["config_source"] = "custom"
        doc = {"ok": True, "conflict": False, "saved_count": 1, "unique_emails": ["work@example.com"]}

        async def _run():
            with mock.patch.object(agy_panel, "collect_system_status", return_value=st_free), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value=doc), \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.2.3.4", "country_code": "DE"}, "google_ms": 50}), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None):
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=True)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)

                    note = app.query_one("#vpn-free-repo-note")
                    self.assertFalse(note.has_class("hidden"))
                    self.assertIn("0xRadikal/Free-v2ray-Configs", str(note.render()))

                    # Switching to custom/personal config hides the free repo note
                    app._render_vpn_tab(st_custom)
                    self.assertTrue(note.has_class("hidden"))

                    # Clicking Free shows the repo toast only once (persisted in pdir)
                    with mock.patch.object(app, "_scan_and_optionally_connect") as m_scan, \
                         mock.patch.object(app, "notify") as m_notify:
                        app._on_scan_free()
                        app._on_scan_free()
                        self.assertEqual(m_scan.call_count, 2)
                        repo_toasts = [
                            c for c in m_notify.call_args_list
                            if "0xRadikal/Free-v2ray-Configs" in str(c.args[0])
                        ]
                        self.assertEqual(len(repo_toasts), 1)

        asyncio.run(_run())

    def test_startup_worker_checks_find_unattached_antigravity(self):
        st = _fake_status(proxy_on=True)
        ok_diag = [agy_panel.agy_launcher.CheckResult("Python", True, "ok")]

        async def _run():
            with mock.patch.object(agy_panel.agy_launcher, "run_diagnostics", return_value=ok_diag), \
                 mock.patch.object(agy_panel, "enable_proxy_service", return_value=(True, "ok", 8899)), \
                 mock.patch.object(agy_panel.agy_launcher, "_is_antigravity_running", return_value=True), \
                 mock.patch.object(agy_panel.agy_launcher, "find_unattached_antigravity", return_value=[999]) as m_unatt, \
                 mock.patch.object(agy_panel.agy_launcher, "run_one_click", return_value=0) as m_launch, \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.2.3.4", "country_code": "DE"}, "google_ms": 40}), \
                 mock.patch.object(agy_panel, "collect_system_status", return_value=st), \
                 mock.patch.object(agy_accounts, "doctor_accounts", return_value={"ok": True, "conflict": False}), \
                 mock.patch.object(agy_panel.agy_version, "check_for_updates", return_value=None):
                app = agy_tui.AgyConnectTUI(preferred_port=8899, pdir=self.pdir, skip_startup=False)
                async with app.run_test(size=(120, 42)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause(0.1)
                    m_unatt.assert_called()
                    m_launch.assert_called_once()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
