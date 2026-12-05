#!/usr/bin/env python3
"""
Modern interactive Terminal UI (Textual) for AgyConnect Control Center.

Provides a clean, non-confusing, animated dashboard with:
- Dedicated Startup Gate screen that completes all checks before revealing the dashboard
- Prominent Top Bar (Telegram, Star GitHub, blinking Update badge, live Status pill)
- High-visibility pill Navigation Bar (Dashboard, VPN & Scanner, Accounts, Diagnostics)
- Quick Account Switcher right inside Dashboard + full Accounts management tab
- Tactile hover-highlighted buttons, mouse & keyboard support, and toast notifications
"""
import atexit
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import types
import webbrowser

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
_VENDOR = os.path.join(_HERE, "vendor")
if os.path.isdir(_VENDOR) and _VENDOR not in sys.path:
    sys.path.insert(0, _VENDOR)

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ItemGrid, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    ContentSwitcher,
    DataTable,
    Footer,
    Input,
    Label,
    ProgressBar,
    Select,
    Static,
    Switch,
    TextArea,
)

import agy_accounts  # noqa: E402
import agy_browser_region  # noqa: E402
import agy_checker  # noqa: E402
import agy_launcher  # noqa: E402
import agy_panel  # noqa: E402
import agy_version  # noqa: E402
import agy_vpn  # noqa: E402


APP_CSS = """
Screen {
    background: #0f111a;
    color: #c0caf5;
    scrollbar-size: 1 1;
    scrollbar-color: #5b7ce6 #161a2b;
    scrollbar-color-hover: #89b4fa #242b47;
    scrollbar-color-active: #7dcfff #2d375c;
}

VerticalScroll {
    scrollbar-size: 1 1;
    scrollbar-color: #5b7ce6 #161a2b;
    scrollbar-color-hover: #89b4fa #242b47;
    scrollbar-color-active: #7dcfff #2d375c;
}

/* Dedicated Startup Gate (runs before dashboard appears) */
#startup-gate {
    width: 100%;
    height: 1fr;
    align: center middle;
    background: #0f111a;
}

#startup-gate.hidden {
    display: none;
}

#startup-panel {
    width: 72;
    max-width: 92%;
    height: auto;
    background: #161a29;
    border: round #7aa2f7;
    padding: 2 3;
}

#startup-brand {
    color: #7aa2f7;
    text-style: bold;
    margin-bottom: 1;
    text-align: center;
    width: 100%;
}

#startup-subtitle {
    color: #737aa2;
    text-align: center;
    width: 100%;
    margin-bottom: 1;
}

#startup-progress {
    width: 100%;
    margin-bottom: 1;
}

#startup-steps-text {
    background: #111421;
    border: round #292e42;
    padding: 1 2;
}

/* Main App Shell */
#app-shell {
    height: 1fr;
    width: 100%;
}

#app-shell.hidden {
    display: none;
}

/* Top Header Bar */
#top-bar {
    height: auto;
    min-height: 3;
    background: #161926;
    border-bottom: solid #292e42;
    padding: 0 2;
    layout: horizontal;
    align: left middle;
}

#top-bar.compact {
    layout: vertical;
    padding: 0 1;
}

#brand-title {
    width: 1fr;
    color: #7aa2f7;
    text-style: bold;
    content-align: left middle;
    height: 3;
}

#top-bar.compact #brand-title {
    width: 100%;
    height: 1;
}

#top-actions {
    width: auto;
    height: auto;
    layout: horizontal;
    align: right middle;
}

#top-bar.compact #top-actions {
    width: 100%;
    layout: grid;
    grid-size: 2;
    grid-gutter: 0 1;
}

#top-bar.compact #top-actions > * {
    width: 1fr;
    min-width: 0;
    margin-right: 0;
}

.top-pill-btn {
    width: auto;
    min-width: 10;
    height: 3;
    margin-right: 1;
    padding: 0 1;
    background: #1e2336;
    color: #a9b1d6;
    border: round #323b5c;
    text-style: bold;
    transition: background 150ms, border 150ms, color 150ms;
}

.top-pill-btn:hover {
    background: #2b3454;
    border: heavy #7dcfff;
    color: #ffffff;
}

#btn-top-gh {
    color: #e0af68;
}

#btn-top-tg {
    color: #7dcfff;
}

#update-pill {
    width: auto;
    min-width: 14;
    height: 3;
    margin-right: 1;
    padding: 0 1;
    background: #473614;
    color: #ffd580;
    border: round #e0af68;
    text-style: bold;
    transition: background 200ms, border 200ms, color 200ms;
}

#update-pill.blink-on {
    background: #9e6514;
    color: #ffffff;
    border: heavy #fff1b8;
}

#update-pill:hover {
    background: #b8781b;
    border: heavy #ffffff;
    color: #ffffff;
}

#update-pill.hidden {
    display: none;
}

#status-pill {
    width: auto;
    padding: 0 1;
    height: 3;
    background: #1e2336;
    color: #a9b1d6;
    border: round #2b324b;
    text-style: bold;
    content-align: center middle;
}

#status-pill.ok {
    background: #182b22;
    border: round #3c7050;
    color: #9ece6a;
}

#status-pill.warn {
    background: #2f2616;
    border: round #8a6d33;
    color: #e0af68;
}

#status-pill.err {
    background: #2f1b24;
    border: round #7d3849;
    color: #f7768e;
}

/* Prominent Navigation Bar */
#nav-bar {
    height: auto;
    background: #131622;
    border-bottom: solid #292e42;
    padding: 0 2;
    layout: horizontal;
    align: left middle;
}

#nav-bar.compact {
    layout: grid;
    grid-size: 2;
    grid-gutter: 0 1;
    padding: 0 1;
}

.nav-btn {
    width: 1fr;
    height: 3;
    margin: 0 1 0 0;
    background: #191d2d;
    color: #9aa5ce;
    border: round #2e3652;
    text-style: bold;
    transition: background 150ms, border 150ms, color 150ms;
}

#nav-bar.compact .nav-btn {
    margin: 0;
}

.nav-btn:hover {
    background: #252c45;
    border: heavy #7aa2f7;
    color: #ffffff;
}

.nav-btn.nav-active {
    background: #334a85;
    border: heavy #7dcfff;
    color: #ffffff;
}

#nav-diag {
    margin-right: 0;
}

/* Content Switcher & Views */
#main-switcher {
    height: 1fr;
}

.tab-page {
    padding: 1 2;
    height: 1fr;
}

.section-scroll {
    height: 1fr;
}

/* Cards & Grids */
#cards-row {
    layout: grid;
    grid-size: 3;
    grid-gutter: 1 2;
    height: auto;
    margin-bottom: 1;
}

#cards-row.compact {
    grid-size: 1;
}

.card {
    background: #171b2b;
    border: round #2b324b;
    padding: 1 2;
    height: auto;
    min-height: 8;
    transition: border 180ms, background 180ms;
}

.card:hover {
    border: round #4c5a8a;
    background: #1a1f31;
}

.card-title {
    color: #7aa2f7;
    text-style: bold;
    margin-bottom: 1;
}

.card-body {
    color: #c0caf5;
}

.panel-box {
    background: #171b2b;
    border: round #2b324b;
    padding: 1 2;
    height: auto;
    margin-bottom: 1;
}

/* Tactile Action Bars & Buttons */
.action-bar {
    layout: grid;
    grid-gutter: 0 1;
    width: 1fr;
    height: auto;
    margin-bottom: 1;
}

.action-bar Button {
    width: 1fr;
    min-width: 0;
    margin-right: 0;
    padding: 0 1;
}

Button {
    background: #222840;
    color: #c0caf5;
    border: round #3a456e;
    height: 3;
    padding: 0 2;
    text-style: bold;
    transition: background 140ms, border 140ms, color 140ms;
}

Button:hover {
    background: #313b5e;
    border: heavy #7dcfff;
    color: #ffffff;
}

Button:focus {
    background: #36426b;
    border: heavy #bb9af7;
    color: #ffffff;
}

Button:disabled {
    opacity: 0.45;
    border: round #262c42;
}

Button.-primary {
    background: #2f4682;
    border: round #5677cc;
    color: #ffffff;
}

Button.-primary:hover {
    background: #4261b0;
    border: heavy #89b4fa;
}

Button.-success {
    background: #214530;
    border: round #44855d;
    color: #b9f27c;
}

Button.-success:hover {
    background: #2c5e41;
    border: heavy #9ece6a;
    color: #ffffff;
}

Button.-error {
    background: #4a202c;
    border: round #8c3e52;
    color: #ff9db0;
}

Button.-error:hover {
    background: #692c3e;
    border: heavy #f7768e;
    color: #ffffff;
}

Button.-warning {
    background: #4a391b;
    border: round #967436;
    color: #ffcf75;
}

Button.-warning:hover {
    background: #695126;
    border: heavy #e0af68;
    color: #ffffff;
}

Button.compact-btn {
    height: 3;
    min-width: 12;
    padding: 0 1;
}

/* Alert Banner */
#autofix-banner {
    background: #2b2316;
    border: round #e0af68;
    padding: 1 2;
    margin-bottom: 1;
    layout: horizontal;
    align: left middle;
    height: auto;
}

#autofix-banner.compact {
    layout: vertical;
    padding: 1 1;
}

#autofix-banner.hidden {
    display: none;
}

#autofix-text {
    width: 1fr;
    color: #f6d594;
}

#autofix-banner.compact #autofix-text {
    width: 100%;
    margin-bottom: 1;
}

/* Dashboard Bottom 2-Column Grid (Quick VPN + Quick Account Switcher) */
#dash-bottom-grid {
    layout: grid;
    grid-size: 2;
    grid-gutter: 1 2;
    height: auto;
    margin-bottom: 1;
}

#dash-bottom-grid.compact {
    grid-size: 1;
}

#dash-vpn-box {
    background: #171b2b;
    border: round #2b324b;
    padding: 0 2;
    height: auto;
}

#vpn-power-wrap {
    width: 100%;
    height: auto;
    align: center middle;
    margin-bottom: 0;
}

#btn-dash-vpn-power {
    width: 18;
    height: 5;
    border: round #565f89;
    background: #222840;
    color: #c0caf5;
    text-style: bold;
    content-align: center middle;
}

#btn-dash-vpn-power:hover {
    border: heavy #7dcfff;
    background: #2f3859;
    color: #ffffff;
}

#btn-dash-vpn-power.vpn-on {
    background: #1c4730;
    border: heavy #9ece6a;
    color: #b9f27c;
}

#btn-dash-vpn-power.vpn-on:hover {
    background: #266142;
    border: heavy #c3f593;
    color: #ffffff;
}

#btn-dash-vpn-power.vpn-busy {
    background: #3f3116;
    border: heavy #e0af68;
    color: #ffd580;
}

#btn-dash-vpn-power.vpn-repair {
    background: #3a2411;
    border: heavy #e0af68;
    color: #ffd580;
}

.maint-banner {
    width: 100%;
    height: auto;
    background: #33240f;
    border: round #e0af68;
    color: #ffd580;
    padding: 0 1;
    margin-bottom: 1;
}

.maint-banner.hidden {
    display: none;
}

#vpn-health-line {
    width: 100%;
    height: auto;
    margin-bottom: 1;
}

#vpn-free-repo-note {
    width: 100%;
    height: auto;
    color: #7dcfff;
    margin-bottom: 1;
}

#vpn-free-repo-note.hidden {
    display: none;
}

#dash-vpn-status {
    width: 100%;
    text-align: center;
    color: #a9b1d6;
    margin-bottom: 0;
}

#dash-vpn-progress-box {
    background: #131726;
    border: round #3d59a1;
    padding: 0 1;
    height: auto;
    margin-bottom: 1;
}

#dash-vpn-progress-box.hidden {
    display: none;
}

#dash-vpn-sources {
    layout: grid;
    grid-gutter: 0 1;
    height: auto;
    width: 1fr;
}

#dash-vpn-sources Button {
    width: 1fr;
    min-width: 0;
    margin-right: 0;
    padding: 0 1;
}

/* Dashboard Quick Account Box */
#dash-account-box {
    background: #171b2b;
    border: round #2b324b;
    padding: 1 2;
    height: auto;
}

#dash-account-head {
    layout: horizontal;
    height: auto;
    align: left middle;
    margin-bottom: 1;
}

#dash-account-title {
    width: 1fr;
    color: #7dcfff;
    text-style: bold;
}

#dash-account-head Button.icon-btn {
    min-width: 5;
    width: auto;
    height: 3;
    padding: 0 1;
    margin-left: 1;
}

#dash-acc-table {
    height: auto;
    max-height: 7;
    min-height: 4;
}

/* VPN & Scanner */
#vpn-status-strip {
    background: #171b2b;
    border: round #2b324b;
    padding: 1 2;
    height: auto;
    layout: horizontal;
    align: left middle;
    margin-bottom: 1;
}

#vpn-status-strip.compact {
    layout: vertical;
    padding: 1 1;
}

#vpn-status-text {
    width: 1fr;
}

#vpn-status-strip.compact #vpn-status-text {
    width: 100%;
    margin-bottom: 1;
}

#vpn-dpi-wrap {
    width: auto;
    layout: horizontal;
    align: right middle;
    height: auto;
}

#vpn-status-strip.compact #vpn-dpi-wrap {
    width: 100%;
    align: left middle;
}

#vpn-dpi-label {
    margin-right: 1;
    color: #a9b1d6;
    content-align: center middle;
    height: 3;
}

#btn-scan-settings {
    margin-left: 1;
}

#scan-progress-box {
    background: #151928;
    border: round #3d59a1;
    padding: 1 2;
    height: auto;
    margin-bottom: 1;
}

#scan-progress-box.hidden {
    display: none;
}

#vpn-view-toggle {
    layout: horizontal;
    height: auto;
    margin-bottom: 1;
    align: left middle;
}

#vpn-view-toggle.compact {
    layout: vertical;
}

#vpn-view-toggle.hidden {
    display: none;
}

#vpn-view-toggle Button {
    margin-right: 1;
}

#vpn-view-hint {
    width: 1fr;
    color: #737aa2;
    content-align: right middle;
    height: 3;
}

#vpn-view-toggle.compact #vpn-view-hint {
    width: 100%;
    height: auto;
    content-align: left middle;
    margin-top: 1;
}

/* DataTable */
DataTable {
    background: #131624;
    border: round #292e42;
    height: auto;
    min-height: 8;
    max-height: 22;
    margin-bottom: 1;
    scrollbar-size: 1 1;
    scrollbar-color: #5b7ce6 #161a2b;
    scrollbar-color-hover: #89b4fa #242b47;
}

DataTable > .datatable--header {
    background: #1d2236;
    color: #7aa2f7;
    text-style: bold;
}

DataTable > .datatable--cursor {
    background: #2c3556;
    color: #ffffff;
    text-style: bold;
}

DataTable > .datatable--hover {
    background: #222944;
}

/* Accounts */
#acc-header-strip {
    background: #171b2b;
    border: round #2b324b;
    padding: 1 2;
    margin-bottom: 1;
    height: auto;
}

#acc-conflict-banner {
    background: #2e1f26;
    border: round #f7768e;
    color: #ff9db0;
    padding: 1 2;
    margin-bottom: 1;
    height: auto;
}

#acc-conflict-banner.hidden {
    display: none;
}

/* Diagnostics */
#diag-grid {
    layout: vertical;
    height: auto;
    margin-bottom: 1;
}

/* Modals */
ModalScreen {
    align: center middle;
    background: rgba(8, 10, 18, 0.78);
}

ModalScreen.too-small .modal-box {
    display: none;
}

/* Too-small terminal guard (prevents zero/negative wrap widths) */
#too-small-banner {
    display: none;
    width: 100%;
    height: 1fr;
    padding: 0;
    border: none;
    content-align: center middle;
    text-align: center;
    text-wrap: nowrap;
    text-overflow: ellipsis;
    color: #e0af68;
    background: #0f111a;
}

Screen.too-small #too-small-banner {
    display: block;
}

Screen.too-small #top-bar,
Screen.too-small #startup-gate,
Screen.too-small #app-shell,
Screen.too-small #scroll-hint-bar,
Screen.too-small Footer {
    display: none;
}

.modal-box {
    width: 74;
    max-width: 94%;
    height: auto;
    max-height: 92%;
    background: #191d2e;
    border: round #7aa2f7;
    padding: 1 2;
}

.modal-body-scroll {
    height: auto;
    max-height: 1fr;
    width: 100%;
}

.modal-scroll-hint {
    width: 100%;
    height: 1;
    background: #1e2640;
    color: #7dcfff;
    text-align: center;
    text-style: bold;
    margin-top: 1;
}

.modal-scroll-hint.hidden {
    display: none;
}

.modal-title {
    color: #7aa2f7;
    text-style: bold;
    margin-bottom: 1;
}

.modal-desc {
    color: #a9b1d6;
    margin-bottom: 1;
}

.modal-buttons {
    layout: grid;
    grid-gutter: 0 1;
    width: 1fr;
    height: auto;
    margin-top: 1;
}

.modal-buttons Button {
    width: 1fr;
    min-width: 0;
    margin-left: 0;
    padding: 0 1;
}

#star-modal-box {
    border: round #e0af68;
}

#star-header-row {
    layout: horizontal;
    width: 100%;
    height: auto;
    align: left middle;
    margin-bottom: 1;
}

#star-header-row .modal-title {
    width: 1fr;
    margin-bottom: 0;
    color: #e0af68;
}

#btn-star-x {
    width: 5;
    min-width: 5;
    height: 1;
    padding: 0;
    border: none;
    background: #2b2338;
    color: #f7768e;
    text-style: bold;
}

#btn-star-x:hover {
    background: #f7768e;
    color: #151722;
}

#star-reaction {
    width: 100%;
    padding: 0 1;
    margin-bottom: 1;
    background: #232036;
    border: round #e0af68;
    color: #ff9e64;
    text-style: bold;
}

#star-reaction.hidden {
    display: none;
}

.field-row {
    layout: horizontal;
    height: auto;
    margin-bottom: 1;
    align: left middle;
}

.field-label {
    width: 22;
    color: #a9b1d6;
    content-align: left middle;
    height: 3;
}

.field-row Input, .field-row Select {
    width: 1fr;
}

TextArea {
    height: 8;
    min-height: 5;
    background: #111420;
    border: round #323b5c;
    margin-bottom: 1;
}

Input {
    background: #111420;
    border: round #323b5c;
    color: #c0caf5;
}

Input:focus {
    border: round #7aa2f7;
}

/* Scroll Indicator Bar */
#scroll-hint-bar {
    width: 100%;
    height: 1;
    background: #1b233b;
    color: #7dcfff;
    text-align: center;
    text-style: bold;
}

#scroll-hint-bar.at-bottom {
    background: #161b2e;
    color: #9ece6a;
}

#scroll-hint-bar:hover {
    background: #263152;
    color: #ffffff;
}

#scroll-hint-bar.hidden {
    display: none;
}

Footer {
    background: #141724;
    color: #737aa2;
}

Footer > .footer--key {
    background: #242a42;
    color: #7aa2f7;
}

Footer > .footer--description {
    color: #a9b1d6;
}
"""

_NAV_PAGES = ("tab-dashboard", "tab-vpn", "tab-accounts", "tab-diag")
_NAV_BTN_MAP = {
    "tab-dashboard": "#nav-dashboard",
    "tab-vpn": "#nav-vpn",
    "tab-accounts": "#nav-accounts",
    "tab-diag": "#nav-diag",
}

STARTUP_HARD_TIMEOUT_SEC = 22.0


def _safe_str(val, fallback="-"):
    txt = str(val).strip() if val is not None else ""
    return txt if txt else fallback


class HintVerticalScroll(VerticalScroll):
    """VerticalScroll that notifies its active screen/app on scroll or size changes."""

    def watch_scroll_y(self, old_value: float, new_value: float) -> None:
        super().watch_scroll_y(old_value, new_value)
        self._notify_scroll_changed()

    def watch_virtual_size(self, old_value, new_value) -> None:
        self._notify_scroll_changed()

    def on_resize(self, event) -> None:
        self._notify_scroll_changed()

    def _notify_scroll_changed(self) -> None:
        def _emit() -> None:
            for target in (getattr(self, "screen", None), getattr(self, "app", None)):
                cb = getattr(target, "_on_scroll_changed", None)
                if callable(cb):
                    try:
                        cb(self)
                    except Exception:
                        pass

        try:
            self.call_after_refresh(_emit)
        except Exception:
            pass


class ScrollHintBar(Static):
    """Clickable bottom hint bar that tells users when more content is below/above."""

    def on_click(self) -> None:
        app = getattr(self, "app", None)
        if app and hasattr(app, "action_scroll_hint_click"):
            app.action_scroll_hint_click()


class BaseModal(ModalScreen):
    """ModalScreen base with PgUp/PgDn body scrolling and an automatic scroll indicator."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
        Binding("pagedown", "scroll_modal_down", "Scroll ↓", show=False),
        Binding("pageup", "scroll_modal_up", "Scroll ↑", show=False),
    ]

    def on_mount(self) -> None:
        self._fit_modal_body()
        self.call_after_refresh(self._update_modal_scroll_hint)
        self.set_timer(0.06, self._update_modal_scroll_hint)

    def on_resize(self, event) -> None:
        self._fit_modal_body()
        self.call_after_refresh(self._update_modal_scroll_hint)

    def _fit_modal_body(self) -> None:
        try:
            screen_w = self.app.size.width or 80
            screen_h = self.app.size.height or 24
        except Exception:
            screen_w, screen_h = 80, 24
        if screen_w < 36 or screen_h < 10:
            self.add_class("too-small")
            return
        self.remove_class("too-small")
        vs = self._get_modal_scroller()
        if vs is None:
            return
        vs.styles.max_height = max(5, screen_h - 14)

    def _on_scroll_changed(self, _widget=None) -> None:
        self._update_modal_scroll_hint()

    def _get_modal_scroller(self):
        try:
            return self.query_one(".modal-body-scroll", VerticalScroll)
        except Exception:
            return None

    def action_scroll_modal_down(self) -> None:
        vs = self._get_modal_scroller()
        if vs is not None and vs.max_scroll_y > 0:
            vs.scroll_page_down(animate=False)

    def action_scroll_modal_up(self) -> None:
        vs = self._get_modal_scroller()
        if vs is not None and vs.max_scroll_y > 0:
            vs.scroll_page_up(animate=False)

    def _update_modal_scroll_hint(self) -> None:
        try:
            hint = self.query_one(".modal-scroll-hint", Static)
        except Exception:
            return
        vs = self._get_modal_scroller()
        if vs is None or vs.max_scroll_y <= 0:
            hint.add_class("hidden")
            return
        hint.remove_class("hidden")
        if vs.scroll_y < vs.max_scroll_y:
            pct = int(round((vs.scroll_y / max(1, vs.max_scroll_y)) * 100))
            hint.update(f"↓ More options below — Scroll / PgDn ({pct}%)")
        else:
            hint.update("↑ End of dialog — Scroll / PgUp to go up")


class ConfirmModal(BaseModal):
    """Reusable Yes/No confirmation modal."""

    BINDINGS = BaseModal.BINDINGS

    def __init__(self, title, body, confirm_label="Confirm", confirm_variant="primary"):
        super().__init__()
        self._title = title
        self._body = body
        self._confirm_label = confirm_label
        self._confirm_variant = confirm_variant

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box"):
            yield Label(self._title, classes="modal-title")
            with HintVerticalScroll(classes="modal-body-scroll"):
                yield Static(self._body, classes="modal-desc")
            yield Static("", classes="modal-scroll-hint hidden")
            with ItemGrid(classes="modal-buttons", min_column_width=16):
                yield Button("Cancel", id="btn-cancel")
                yield Button(self._confirm_label, variant=self._confirm_variant, id="btn-ok")

    @on(Button.Pressed, "#btn-cancel")
    def action_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#btn-ok")
    def _on_ok(self) -> None:
        self.dismiss(True)


class SafePasteArea(TextArea):
    """TextArea that tolerates very large pasted config lists without crashing.

    - Disables soft-wrapping so long single-line Base64 / VLESS links cannot
      hang Textual's line wrapper.
    - Very large pastes (>= PASTE_PREVIEW_THRESHOLD, > PASTE_MAX_PREVIEW_LINES,
      or containing huge single lines) are stored safely in ``_buffered_text``
      while the widget renders only a lightweight preview.
    """

    PASTE_LOAD_THRESHOLD = 4_000
    PASTE_PREVIEW_THRESHOLD = 20_000
    PASTE_MAX_PREVIEW_LINES = 100
    PASTE_MAX_LINE_LEN = 1_500
    PASTE_MAX_CHARS = 4_000_000

    def __init__(self, text: str = "", **kwargs) -> None:
        kwargs.setdefault("soft_wrap", False)
        super().__init__(text, **kwargs)
        self._buffered_text = None
        self._preview_text = None

    def _clamp_paste(self, text: str) -> str:
        text = text or ""
        if len(text) > self.PASTE_MAX_CHARS:
            try:
                self.app.notify(
                    "Pasted text was very large; only the first portion was kept.",
                    severity="warning",
                    timeout=4.0,
                )
            except Exception:
                pass
            text = text[: self.PASTE_MAX_CHARS]
        return text

    def _needs_buffered_preview(self, text: str) -> bool:
        if len(text) >= self.PASTE_PREVIEW_THRESHOLD:
            return True
        lines = text.splitlines()
        if len(lines) > self.PASTE_MAX_PREVIEW_LINES:
            return True
        return any(len(ln) > self.PASTE_MAX_LINE_LEN for ln in lines[:40])

    def _build_preview(self, text: str) -> str:
        lines = text.splitlines()
        head = [
            (ln[:120] + "..." if len(ln) > 120 else ln)
            for ln in lines[:20]
        ]
        kb = len(text) / 1024.0
        extra = max(0, len(lines) - len(head))
        footer = (
            f"\n--- [Safely buffered {len(lines)} lines ({kb:.1f} KB) in memory. "
            f"{extra} more line(s) hidden to prevent terminal crash — click Scan Only to test all] ---"
        )
        return "\n".join(head) + footer

    def _apply_large_text(self, text: str) -> None:
        existing_full = self.get_full_text()
        if existing_full.strip() and not self._buffered_text:
            combined = existing_full.rstrip("\n") + "\n" + text
        elif self._buffered_text and self.text == self._preview_text:
            combined = self._buffered_text.rstrip("\n") + "\n" + text
        else:
            combined = text
        combined = self._clamp_paste(combined)
        if self._needs_buffered_preview(combined):
            self._buffered_text = combined
            preview = self._build_preview(combined)
            self._preview_text = preview
            self.load_text(preview)
            try:
                self.app.notify(
                    f"Large paste ({len(combined.splitlines())} lines) buffered safely for scanning.",
                    timeout=3.5,
                )
            except Exception:
                pass
        else:
            self._buffered_text = None
            self._preview_text = None
            self.load_text(combined)
        self.move_cursor(self.document.end)
        self.focus()

    def get_full_text(self) -> str:
        if self._buffered_text is not None:
            if self.text == self._preview_text:
                return self._buffered_text
            self._buffered_text = None
            self._preview_text = None
        return self.text

    async def _on_paste(self, event) -> None:
        try:
            text = self._clamp_paste(getattr(event, "text", "") or "")
            if (
                self._buffered_text is not None
                or len(text) >= self.PASTE_LOAD_THRESHOLD
                or self._needs_buffered_preview(text)
            ):
                event.stop()
                event.prevent_default()
                self._apply_large_text(text)
                return
            event.text = text
            await super()._on_paste(event)
        except Exception:
            try:
                event.stop()
                event.prevent_default()
            except Exception:
                pass
            try:
                self._apply_large_text(self._clamp_paste(getattr(event, "text", "") or ""))
            except Exception:
                pass

    def action_paste(self) -> None:
        try:
            text = self._clamp_paste(self.app.clipboard or "")
            if (
                self._buffered_text is not None
                or len(text) >= self.PASTE_LOAD_THRESHOLD
                or self._needs_buffered_preview(text)
            ):
                self._apply_large_text(text)
                return
            super().action_paste()
        except Exception:
            try:
                self._apply_large_text(self._clamp_paste(self.app.clipboard or ""))
            except Exception:
                pass


class ImportConfigsModal(BaseModal):
    """Import configs from a local file into configs.txt."""

    BINDINGS = BaseModal.BINDINGS

    def __init__(self, target_path: str = ""):
        super().__init__()
        self._target_path = target_path

    def compose(self) -> ComposeResult:
        dest_hint = f"\nTarget configs file: {self._target_path}" if self._target_path else ""
        with Vertical(classes="modal-box"):
            yield Label("Import Configs From File", classes="modal-title")
            with HintVerticalScroll(classes="modal-body-scroll"):
                yield Static(
                    "Choose a .txt / .json file containing vless://, vmess://, trojan://, ss:// links "
                    "or subscription text. Valid links are saved into configs.txt and tested from there."
                    + dest_hint,
                    classes="modal-desc",
                )
                with Horizontal(classes="field-row"):
                    yield Label("File path:", classes="field-label")
                    yield Input(placeholder=r"e.g. C:\Users\me\Downloads\configs.txt", id="import-path")
            yield Static("", classes="modal-scroll-hint hidden")
            with ItemGrid(classes="modal-buttons", min_column_width=16):
                yield Button("Browse...", id="btn-import-browse")
                yield Button("Cancel", id="btn-cancel-import")
                yield Button("Import & Test", variant="success", id="btn-import-run")

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one("#import-path", Input).focus()

    @on(Button.Pressed, "#btn-cancel-import")
    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#btn-import-browse")
    def _on_browse(self) -> None:
        btn = self.query_one("#btn-import-browse", Button)
        btn.disabled = True
        btn.label = "Opening..."
        self._browse_worker()

    @work(thread=True)
    def _browse_worker(self) -> None:
        path = _pick_configs_file()
        self.app.call_from_thread(self._after_browse, path)

    def _after_browse(self, path: str) -> None:
        try:
            btn = self.query_one("#btn-import-browse", Button)
            btn.disabled = False
            btn.label = "Browse..."
        except Exception:
            pass
        if path:
            try:
                self.query_one("#import-path", Input).value = path
            except Exception:
                pass
        else:
            try:
                self.app.notify(
                    "File picker cancelled or unavailable. You can type or paste the file path manually.",
                    severity="warning",
                )
            except Exception:
                pass

    @on(Button.Pressed, "#btn-import-run")
    def _on_import(self) -> None:
        path = self.query_one("#import-path", Input).value.strip()
        self.dismiss({"path": path} if path else None)


def _pick_configs_file():
    """Best-effort native file picker; returns '' if cancelled or unavailable."""
    script = (
        "import tkinter as tk\n"
        "from tkinter import filedialog\n"
        "root = tk.Tk()\n"
        "root.withdraw()\n"
        "try:\n"
        "    root.attributes('-topmost', True)\n"
        "except Exception:\n"
        "    pass\n"
        "path = filedialog.askopenfilename(\n"
        "    title='Select a configs file',\n"
        "    filetypes=[('Config files', '*.txt *.json *.conf *.list'), ('All files', '*.*')],\n"
        ")\n"
        "root.destroy()\n"
        "print(path or '')\n"
    )
    try:
        r = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=120,
            **agy_launcher._subprocess_flags(),
        )
        if r.returncode == 0:
            return (r.stdout or "").strip()
    except Exception:
        pass

    # Fallback when tkinter is absent (e.g., Windows Embeddable / stripped Python)
    try:
        if sys.platform == "win32":
            ps_script = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "$d = New-Object System.Windows.Forms.OpenFileDialog; "
                "$d.Title = 'Select a configs file'; "
                "$d.Filter = 'Config files (*.txt;*.json;*.conf;*.list)|*.txt;*.json;*.conf;*.list|All files (*.*)|*.*'; "
                "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.FileName }"
            )
            r = subprocess.run(
                ["powershell", "-NoProfile", "-STA", "-Command", ps_script],
                capture_output=True,
                text=True,
                timeout=120,
                **agy_launcher._subprocess_flags(),
            )
            if r.returncode == 0:
                return (r.stdout or "").strip()
        elif sys.platform == "darwin" and shutil.which("osascript"):
            r = subprocess.run(
                [
                    "osascript",
                    "-e",
                    'POSIX path of (choose file with prompt "Select a configs file")',
                ],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if r.returncode == 0:
                return (r.stdout or "").strip()
        else:
            if shutil.which("zenity"):
                r = subprocess.run(
                    ["zenity", "--file-selection", "--title=Select a configs file"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if r.returncode == 0:
                    return (r.stdout or "").strip()
            elif shutil.which("kdialog"):
                r = subprocess.run(
                    ["kdialog", "--getopenfilename", ".", "*.txt *.json *.conf *.list|Config files"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if r.returncode == 0:
                    return (r.stdout or "").strip()
    except Exception:
        pass
    return ""


class PasteConfigsModal(BaseModal):
    """Modal for pasting V2Ray links, Base64, file path, or subscription URL."""

    BINDINGS = BaseModal.BINDINGS

    def __init__(self, configs_path: str = "", configs_count: int = 0):
        super().__init__()
        self._configs_path = configs_path
        self._configs_count = configs_count

    def compose(self) -> ComposeResult:
        maint = agy_vpn.maintenance_mode()
        cfg_hint = (
            f"Tip: Pasting large lists in a terminal can be unstable. Put your configs in:\n"
            f"  {self._configs_path or 'configs.txt'}\n"
            "or click Import File / Test configs.txt below to read and test directly from file."
        )
        with Vertical(classes="modal-box"):
            yield Label("Paste Configs or Subscription URL", classes="modal-title")
            with HintVerticalScroll(classes="modal-body-scroll"):
                yield Static(
                    "Paste vless://, vmess://, trojan://, ss:// links, Base64 text, "
                    "a local file path, or an https:// subscription URL.",
                    classes="modal-desc",
                )
                if maint:
                    yield Static(
                        f"[#e0af68]{agy_vpn.MAINTENANCE_LABEL}[/#e0af68] — Built-in VPN connection is disabled. "
                        "Configs will only be scanned and tested.",
                        classes="maint-banner",
                    )
                yield SafePasteArea("", id="paste-area")
                yield Static(cfg_hint, classes="modal-desc")
            yield Static("", classes="modal-scroll-hint hidden")
            with ItemGrid(classes="modal-buttons", min_column_width=15):
                yield Button(f"📄 Test configs.txt ({self._configs_count})", id="btn-paste-use-file")
                yield Button("📥 Import File", id="btn-paste-import")
                yield Button("📝 Open configs.txt", id="btn-paste-open-file")
                yield Button("Cancel", id="btn-cancel")
                yield Button("Scan Only", variant="primary", id="btn-scan-only")
                yield Button(
                    "Scan & Connect" if not maint else "VPN Maint.",
                    variant="success" if not maint else "default",
                    id="btn-scan-connect",
                    disabled=maint,
                )

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one("#paste-area", SafePasteArea).focus()

    @on(Button.Pressed, "#btn-cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#btn-paste-use-file")
    def _on_use_file(self) -> None:
        self.dismiss({"action": "use_file"})

    @on(Button.Pressed, "#btn-paste-import")
    def _on_import_file(self) -> None:
        self.dismiss({"action": "import_file"})

    @on(Button.Pressed, "#btn-paste-open-file")
    def _on_open_file(self) -> None:
        self.dismiss({"action": "open_file"})

    @on(Button.Pressed, "#btn-scan-only")
    def _on_scan_only(self) -> None:
        txt = self.query_one("#paste-area", SafePasteArea).get_full_text().strip()
        self.dismiss({"text": txt, "connect": False} if txt else None)

    @on(Button.Pressed, "#btn-scan-connect")
    def _on_scan_connect(self) -> None:
        txt = self.query_one("#paste-area", SafePasteArea).get_full_text().strip()
        self.dismiss({"text": txt, "connect": True} if txt else None)


class ScannerSettingsModal(BaseModal):
    """Modal for Anti-DPI, Base/Clean-IP, Free List limit, Xray, and Browser Session."""

    BINDINGS = BaseModal.BINDINGS

    def __init__(self, cfg, pdir):
        super().__init__()
        self._cfg = dict(cfg)
        self._pdir = pdir

    def compose(self) -> ComposeResult:
        br_signed = agy_browser_region.has_browser_session(self._pdir)
        xray_path = agy_checker.find_xray_binary(self._pdir)
        with Vertical(classes="modal-box"):
            yield Label("VPN & Scanner Settings", classes="modal-title")
            with HintVerticalScroll(classes="modal-body-scroll"):
                with Horizontal(classes="field-row"):
                    yield Label("Anti-DPI TLS Fragment:", classes="field-label")
                    yield Switch(value=bool(self._cfg.get("anti_dpi")), id="set-dpi")
                with Horizontal(classes="field-row"):
                    yield Label("Base / Clean IP Link:", classes="field-label")
                    yield Input(
                        value=self._cfg.get("base", ""),
                        placeholder="Optional vless://... or file path",
                        id="set-base",
                    )
                with Horizontal(classes="field-row"):
                    yield Label("Free List Source:", classes="field-label")
                    source_opts = [(s, s) for s in agy_checker.FREE_SOURCES]
                    yield Select(source_opts, value=self._cfg.get("source", "top100"), allow_blank=False, id="set-source")
                with Horizontal(classes="field-row"):
                    yield Label("Free List Limit:", classes="field-label")
                    yield Input(
                        value=str(self._cfg.get("free_limit", 40)),
                        placeholder="40",
                        id="set-limit",
                    )
                yield Static(
                    f"Xray-core: {'Installed (' + xray_path + ')' if xray_path else 'Not installed'}\n"
                    f"Google Browser Session: {'Signed in (Full check active)' if br_signed else 'Not signed in (Fast API mode)'}",
                    classes="modal-desc",
                    id="set-tools-info",
                )
                with ItemGrid(classes="action-bar", min_column_width=22):
                    yield Button("Install / Update Xray", id="btn-xray")
                    if br_signed:
                        yield Button("Logout Browser Session", variant="warning", id="btn-br-logout")
                    else:
                        yield Button("Browser Sign-In", id="btn-br-login")
            yield Static("", classes="modal-scroll-hint hidden")
            with ItemGrid(classes="modal-buttons", min_column_width=16):
                yield Button("Cancel", id="btn-cancel")
                yield Button("Save Settings", variant="primary", id="btn-save")

    @on(Button.Pressed, "#btn-cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#btn-save")
    def _on_save(self) -> None:
        dpi = bool(self.query_one("#set-dpi", Switch).value)
        base = self.query_one("#set-base", Input).value.strip()
        src_val = self.query_one("#set-source", Select).value
        source = str(src_val) if (src_val and src_val != Select.BLANK) else self._cfg.get("source", "top100")
        lim_raw = agy_panel._normalize_digits(self.query_one("#set-limit", Input).value.strip())
        try:
            lim = max(1, min(500, int(lim_raw)))
        except ValueError:
            lim = int(self._cfg.get("free_limit", 40))
        self.dismiss({"action": "save", "anti_dpi": dpi, "base": base, "source": source, "free_limit": lim})

    @on(Button.Pressed, "#btn-xray")
    def _on_xray(self) -> None:
        self.dismiss({"action": "install_xray"})

    @on(Button.Pressed, "#btn-br-login")
    def _on_br_login(self) -> None:
        self.dismiss({"action": "browser_login"})

    @on(Button.Pressed, "#btn-br-logout")
    def _on_br_logout(self) -> None:
        self.dismiss({"action": "browser_logout"})


class AddAccountModal(BaseModal):
    """Cancel-safe 2-step wizard for adding a new Google account to Antigravity."""

    BINDINGS = [
        Binding("escape", "cancel_wizard", "Cancel"),
        Binding("pagedown", "scroll_modal_down", "Scroll ↓", show=False),
        Binding("pageup", "scroll_modal_up", "Scroll ↑", show=False),
    ]

    def __init__(self, pdir, attach_proxy):
        super().__init__()
        self._pdir = pdir
        self._attach_proxy = attach_proxy
        self._begun = False
        self._step = 1

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box"):
            yield Label("Add New Antigravity Account", classes="modal-title")
            with HintVerticalScroll(classes="modal-body-scroll"):
                yield Static(
                    "Preparing clean sign-in window (your current account is safely backed up)...",
                    classes="modal-desc",
                    id="add-acc-msg",
                )
                yield Input(
                    value="",
                    placeholder="Profile name (e.g. work, personal)",
                    id="add-acc-name",
                )
            yield Static("", classes="modal-scroll-hint hidden")
            with ItemGrid(classes="modal-buttons", min_column_width=18):
                yield Button("Cancel & Restore", variant="warning", id="btn-cancel")
                yield Button("I Signed In → Next", variant="primary", id="btn-next")

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one("#add-acc-name", Input).display = False
        self.query_one("#btn-next", Button).disabled = True
        self._start_begin()

    @work(thread=True)
    def _start_begin(self) -> None:
        try:
            info = agy_accounts.begin_add_account(pdir=self._pdir, attach_proxy=self._attach_proxy)
            self._begun = True
            warn = info.get("launch_warning") or ""
            msg = (
                "Step 1 of 2: Sign into your new Google account in Antigravity.\n"
                "Once signed in, click 'I Signed In → Next'."
            )
            if warn:
                msg += f"\n\nNotice: {warn}"
            self.app.call_from_thread(self._set_step1_ready, msg, True)
        except Exception as exc:
            self.app.call_from_thread(self._set_step1_ready, f"Failed to start add-account: {exc}", False)

    def _set_step1_ready(self, msg, ok):
        self.query_one("#add-acc-msg", Static).update(msg)
        self.query_one("#btn-next", Button).disabled = not ok

    @on(Button.Pressed, "#btn-cancel")
    def action_cancel_wizard(self) -> None:
        if self._begun:
            self.query_one("#add-acc-msg", Static).update("Restoring your previous account...")
            self.query_one("#btn-next", Button).disabled = True
            self.query_one("#btn-cancel", Button).disabled = True
            self._do_cancel()
        else:
            self.dismiss({"ok": False, "message": "Cancelled."})

    @work(thread=True)
    def _do_cancel(self) -> None:
        try:
            agy_accounts.cancel_add_account(
                pdir=self._pdir,
                attach_proxy=self._attach_proxy,
                restart=True,
            )
            self.app.call_from_thread(
                self.dismiss,
                {"ok": False, "message": "Cancelled. Previous account restored."},
            )
        except Exception as exc:
            self.app.call_from_thread(
                self.dismiss,
                {"ok": False, "message": f"Restore warning: {exc}"},
            )

    @on(Button.Pressed, "#btn-next")
    def _on_next(self) -> None:
        if self._step == 1:
            self.query_one("#btn-next", Button).disabled = True
            self._detect_live_login()
        else:
            pname = self.query_one("#add-acc-name", Input).value.strip()
            self.query_one("#btn-next", Button).disabled = True
            self._finish_save(pname)

    @work(thread=True)
    def _detect_live_login(self) -> None:
        try:
            live = agy_accounts.capture_live_state()
            if not agy_accounts._has_session_credentials(live):
                agy_accounts.cancel_add_account(
                    pdir=self._pdir,
                    attach_proxy=self._attach_proxy,
                    restart=True,
                )
                self.app.call_from_thread(
                    self.dismiss,
                    {"ok": False, "message": "No new Google login detected; previous account restored."},
                )
                return
            email = live.get("email") or ""
            default_name = agy_accounts.sanitize_profile_name(email) or "new-account"
            self.app.call_from_thread(self._enter_step2, email, default_name)
        except Exception as exc:
            self.app.call_from_thread(self._set_step1_ready, f"Error checking login: {exc}", True)

    def _enter_step2(self, email, default_name):
        self._step = 2
        self.query_one("#add-acc-msg", Static).update(
            f"Step 2 of 2: Detected login ({email or 'token'}).\nChoose a short profile name:"
        )
        inp = self.query_one("#add-acc-name", Input)
        inp.value = default_name
        inp.display = True
        inp.focus()
        btn = self.query_one("#btn-next", Button)
        btn.label = "Save Account"
        btn.variant = "success"
        btn.disabled = False

    @work(thread=True)
    def _finish_save(self, pname) -> None:
        try:
            prof = agy_accounts.finish_add_account(name=pname or None, pdir=self._pdir)
            self.app.call_from_thread(
                self.dismiss,
                {
                    "ok": True,
                    "message": f"Added '{prof['name']}' ({prof.get('email') or 'token'}).",
                },
            )
        except Exception as exc:
            self.app.call_from_thread(self._set_step1_ready, f"Save failed: {exc}", True)


STAR_PROMPT_DELAY_SECONDS = 2 * 24 * 60 * 60
FREE_CONFIG_REPO_URL = f"https://github.com/{agy_checker.FREE_CONFIG_REPO}"


def _free_repo_notice_path(pdir):
    return os.path.join(pdir, "free_repo_notice.json")


def _consume_free_repo_notice(pdir):
    """Return True only the first time Free mode is triggered, persisting across runs."""
    if not pdir:
        return True
    path = _free_repo_notice_path(pdir)
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("shown"):
                return False
        except Exception:
            pass
    try:
        os.makedirs(pdir, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"shown": True, "shown_at": time.time()}, f, indent=2)
        os.replace(tmp, path)
    except Exception:
        pass
    return True


def _star_prompt_path(pdir):
    return os.path.join(pdir, "star_prompt.json")


def _load_star_prompt_state(pdir):
    if not pdir:
        return {}
    path = _star_prompt_path(pdir)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_star_prompt_state(pdir, state):
    if not pdir:
        return
    try:
        os.makedirs(pdir, exist_ok=True)
        path = _star_prompt_path(pdir)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
        os.replace(tmp, path)
    except Exception:
        pass


def _should_show_star_prompt(pdir, now=None):
    """Return True once after 2 days from first_seen_at; persists across updates."""
    if not pdir:
        return False
    now_ts = time.time() if now is None else float(now)
    state = _load_star_prompt_state(pdir)
    if state.get("completed"):
        return False
    first_seen = state.get("first_seen_at")
    if not isinstance(first_seen, (int, float)):
        state["first_seen_at"] = now_ts
        state["completed"] = False
        _save_star_prompt_state(pdir, state)
        return False
    return (now_ts - float(first_seen)) >= STAR_PROMPT_DELAY_SECONDS


def _mark_star_prompt_completed(pdir, action="starred"):
    state = _load_star_prompt_state(pdir)
    if "first_seen_at" not in state:
        state["first_seen_at"] = time.time()
    state["completed"] = True
    state["action"] = action
    state["completed_at"] = time.time()
    _save_star_prompt_state(pdir, state)


class StarSupportModal(BaseModal):
    """Playful one-time modal after 2 days asking for a free GitHub Star."""

    _ESCAPE_MESSAGES = (
        "🥺 Come on, go give a star — I'm just a poor little dev! (It's 100% free :) )",
        "😭 Trying to escape again?! Just one tiny ⭐ Star on GitHub, pleaseee!",
        "😂 Nice try! The X & Cancel buttons are on strike until you pick ⭐ Give a Star or 'I Already Starred'!",
        "🙈 Nope, still not closing! One ⭐ Star = +100 karma & faster updates.",
    )

    def __init__(self, pdir):
        super().__init__()
        self._pdir = pdir
        self._escape_attempts = 0
        self._already_confirming = False

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box", id="star-modal-box"):
            with Horizontal(id="star-header-row"):
                yield Label("⭐ Enjoying AgyConnect? Support Us for Free!", classes="modal-title")
                yield Button("✕", id="btn-star-x")
            with VerticalScroll(classes="modal-body-scroll"):
                yield Static(
                    "You've been using AgyConnect for 2+ days now! 🚀\n\n"
                    "AgyConnect is 100% free & open-source — no ads, no paywalls.\n"
                    "If it's been helpful, come support the project for free by giving\n"
                    "it a ⭐ Star on GitHub! It keeps the project alive & motivates updates.",
                    classes="modal-desc",
                )
                yield Static("", id="star-reaction", classes="hidden")
            yield Static("", classes="modal-scroll-hint hidden")
            with ItemGrid(classes="modal-buttons", min_column_width=18):
                yield Button("Cancel", id="btn-star-cancel")
                yield Button("I Already Starred ⭐", variant="primary", id="btn-star-already")
                yield Button("⭐ Give a Star on GitHub", variant="success", id="btn-star-go")

    def _show_reaction(self, text: str) -> None:
        box = self.query_one("#star-reaction", Static)
        box.update(text)
        box.remove_class("hidden")
        self.call_after_refresh(self._update_modal_scroll_hint)

    @on(Button.Pressed, "#btn-star-x")
    @on(Button.Pressed, "#btn-star-cancel")
    def action_cancel(self) -> None:
        _mark_star_prompt_completed(self._pdir, action="dismissed")
        self.dismiss("dismissed")

    @on(Button.Pressed, "#btn-star-already")
    def _on_already_starred(self) -> None:
        if not self._already_confirming:
            self._already_confirming = True
            self._show_reaction(
                "🧐 Are you suuure???? Be honest — did you really hit that ⭐ Star button?"
            )
            btn = self.query_one("#btn-star-already", Button)
            btn.label = "Yes, I really starred! 😇"
            btn.variant = "warning"
            return
        _mark_star_prompt_completed(self._pdir, action="already_starred")
        try:
            self.app.notify("Alright, I trust you... mostly 😉❤️", timeout=4.5)
        except Exception:
            pass
        self.dismiss("already_starred")

    @on(Button.Pressed, "#btn-star-go")
    def _on_give_star(self) -> None:
        url = agy_panel._github_repo_url()
        try:
            webbrowser.open(url)
        except Exception:
            pass
        _mark_star_prompt_completed(self._pdir, action="starred")
        try:
            self.app.notify("Thank you so much for the ⭐ Star! You're awesome ❤️", timeout=5.0)
        except Exception:
            pass
        self.dismiss("starred")


class AgyConnectTUI(App):
    """AgyConnect Modern Terminal Control Center."""

    TITLE = f"AgyConnect v{agy_version.VERSION}"
    CSS = APP_CSS
    ALLOW_SELECT = True

    BINDINGS = [
        Binding("1", "switch_tab('tab-dashboard')", "Tabs", key_display="1-4"),
        Binding("2", "switch_tab('tab-vpn')", "VPN", show=False),
        Binding("3", "switch_tab('tab-accounts')", "Accounts", show=False),
        Binding("4", "switch_tab('tab-diag')", "Diag", show=False),
        Binding("r", "refresh_all", "Refresh"),
        Binding("c", "toggle_proxy", "Proxy"),
        Binding("l", "launch_antigravity", "Launch"),
        Binding("pagedown", "scroll_page_down", "Scroll ↓"),
        Binding("pageup", "scroll_page_up", "Scroll ↑"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, preferred_port=agy_launcher.DEFAULT_PORT, pdir=None, skip_startup=False):
        super().__init__()
        self.preferred_port = preferred_port
        self.pdir = pdir or agy_panel._proxy_dir()
        self.skip_startup = skip_startup

        self.active_tab = "tab-dashboard"
        self.sys_status = None
        self.ip_rep = None
        self.update_info = None
        self.doctor_rep = None
        self.last_scan_results = []
        self.last_scan_source = ""
        self.vpn_table_mode = "pool"  # "pool" | "scan"
        self.scan_busy = False
        self._launch_busy = False
        self._refresh_busy = False
        self._acc_poll_busy = False
        self.vpn_maintenance = agy_vpn.maintenance_mode()
        self.health_verdict = None
        if self.vpn_maintenance:
            try:
                agy_vpn.disable_for_maintenance(self.pdir)
            except Exception:
                pass
        self._startup_dismissed = bool(skip_startup)
        self._star_prompt_checked = False
        self._free_repo_notified = False
        self._blink_state = False
        self._spin_idx = 0
        self._spinner_frames = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
        self.scanner_cfg = {
            "anti_dpi": False,
            "base": "",
            "source": agy_checker.FREE_SOURCES[0] if agy_checker.FREE_SOURCES else "top100",
            "free_limit": 40,
        }
        try:
            vst = agy_vpn.load_vpn_state(self.pdir)
            if vst.get("anti_dpi"):
                self.scanner_cfg["anti_dpi"] = True
            if vst.get("base_text"):
                self.scanner_cfg["base"] = vst["base_text"]
        except Exception:
            pass

        self._startup_steps = [
            ("pending", "Environment & conflict preflight"),
            ("pending", "Local proxy service"),
            ("pending", "Antigravity attachment"),
            ("pending", "Outbound IP & saved VPN ping check"),
        ]

    def _set_state_fields(self, **kwargs) -> None:
        """Apply state updates on the main UI thread."""
        for k, v in kwargs.items():
            setattr(self, k, v)

    def compose(self) -> ComposeResult:
        yield Static("Terminal too small — resize to >= 36x10", id="too-small-banner")
        with Container(id="top-bar"):
            yield Label(f"◆ AgyConnect  [dim]v{agy_version.VERSION}[/dim]", id="brand-title")
            with Horizontal(id="top-actions"):
                yield Button("💬 Telegram", id="btn-top-tg", classes="top-pill-btn")
                yield Button("⭐ Star GitHub", id="btn-top-gh", classes="top-pill-btn")
                yield Button("🔔 Update!", id="update-pill", classes="hidden")
                yield Static("● CHECKING...", id="status-pill")

        # Dedicated Startup Gate (shown exclusively until startup finishes)
        with Container(id="startup-gate", classes="hidden" if self.skip_startup else ""):
            with Vertical(id="startup-panel"):
                yield Label(f"◆ AgyConnect Control Center  v{agy_version.VERSION}", id="startup-brand")
                yield Static("Connecting and verifying your environment before opening dashboard...", id="startup-subtitle")
                yield ProgressBar(total=4, show_eta=False, id="startup-progress")
                yield Static("", id="startup-steps-text")

        # Main Control Center Shell (hidden while startup runs)
        with Vertical(id="app-shell", classes="" if self.skip_startup else "hidden"):
            with Container(id="nav-bar"):
                yield Button("1 · Dashboard", id="nav-dashboard", classes="nav-btn nav-active")
                yield Button("2 · VPN & Scanner", id="nav-vpn", classes="nav-btn")
                yield Button("3 · Accounts", id="nav-accounts", classes="nav-btn")
                yield Button("4 · Diagnostics", id="nav-diag", classes="nav-btn")

            with ContentSwitcher(initial="tab-dashboard", id="main-switcher"):
                # ---------------- TAB 1: DASHBOARD ----------------
                with Vertical(id="tab-dashboard", classes="tab-page"):
                    with HintVerticalScroll(classes="section-scroll", id="scroll-tab-dashboard"):
                        yield Static(
                            f"🛠 [bold]{agy_vpn.MAINTENANCE_LABEL}[/bold] — Built-in VPN is temporarily disabled. "
                            "Config Checker stays active: drop your config file into configs.txt (or Import File) to test.",
                            id="dash-maint-banner",
                            classes="maint-banner" + ("" if self.vpn_maintenance else " hidden"),
                        )
                        with Container(id="autofix-banner", classes="hidden"):
                            yield Static("", id="autofix-text")
                            yield Button("⚡ Auto-Fix VPN", variant="warning", id="btn-banner-autofix")

                        with Container(id="cards-row"):
                            with Vertical(classes="card", id="card-proxy"):
                                yield Label("🔌 Proxy & Antigravity", classes="card-title")
                                yield Static("Loading...", classes="card-body", id="card-proxy-body")
                            with Vertical(classes="card", id="card-vpn"):
                                yield Label("🛡 Built-in VPN & IP", classes="card-title")
                                yield Static("Loading...", classes="card-body", id="card-vpn-body")
                            with Vertical(classes="card", id="card-account"):
                                yield Label("👤 Active Account", classes="card-title")
                                yield Static("Loading...", classes="card-body", id="card-account-body")

                        with ItemGrid(classes="action-bar", min_column_width=22):
                            yield Button("🚀 Launch Antigravity", variant="primary", id="btn-dash-launch")
                            yield Button("▶ Enable Proxy", variant="success", id="btn-dash-proxy")
                            yield Button("🔍 Check IP", id="btn-dash-ip")
                            yield Button("↻ Refresh", id="btn-dash-refresh")

                        with Container(id="dash-bottom-grid"):
                            with Vertical(id="dash-vpn-box"):
                                yield Label(
                                    "🛡 Built-in VPN (Under Maintenance) & Checker"
                                    if self.vpn_maintenance
                                    else "🛡 Quick VPN (Top 5 Auto-Connect)",
                                    id="dash-vpn-title",
                                    classes="card-title",
                                )
                                with Container(id="vpn-power-wrap"):
                                    yield Button("⏻\nOFF", id="btn-dash-vpn-power")
                                yield Static("Click ⏻ or pick a source below to find Top 5 & connect", id="dash-vpn-status")
                                with Vertical(id="dash-vpn-progress-box", classes="hidden"):
                                    yield Static("Scanning...", id="dash-vpn-progress-lbl")
                                    yield ProgressBar(total=100, show_eta=False, id="dash-vpn-progress-bar")
                                with ItemGrid(id="dash-vpn-sources", min_column_width=17):
                                    yield Button("🌐 Test Free" if self.vpn_maintenance else "🌐 Free", id="btn-dash-vpn-free", classes="compact-btn")
                                    yield Button("📋 Paste / Sub", id="btn-dash-vpn-paste", classes="compact-btn")
                                    yield Button("📄 configs.txt", id="btn-dash-vpn-file", classes="compact-btn")

                            with Vertical(id="dash-account-box"):
                                with Horizontal(id="dash-account-head"):
                                    yield Label("👥 Quick Account Switcher", id="dash-account-title")
                                    yield Button("+", variant="success", id="btn-dash-acc-add", classes="icon-btn")
                                    yield Button("⇄", variant="primary", id="btn-dash-acc-switch", classes="icon-btn")
                                yield DataTable(id="dash-acc-table", cursor_type="row")

                # ---------------- TAB 2: VPN & SCANNER ----------------
                with Vertical(id="tab-vpn", classes="tab-page"):
                    with HintVerticalScroll(classes="section-scroll", id="scroll-tab-vpn"):
                        yield Static(
                            f"🛠 [bold]{agy_vpn.MAINTENANCE_LABEL}[/bold] — Built-in VPN connection is disabled. "
                            "Config Checker is active: put your configs in configs.txt (or click Import File) and click Test configs.txt.",
                            id="vpn-maint-banner",
                            classes="maint-banner" + ("" if self.vpn_maintenance else " hidden"),
                        )
                        with Container(id="vpn-status-strip"):
                            yield Static("Built-in VPN: Loading...", id="vpn-status-text")
                            with Horizontal(id="vpn-dpi-wrap"):
                                yield Label("Anti-DPI:", id="vpn-dpi-label")
                                yield Switch(value=self.scanner_cfg["anti_dpi"], id="switch-dpi")
                                yield Button("⚙ Settings", id="btn-scan-settings", classes="compact-btn")

                        yield Static("Health: checking...", id="vpn-health-line")
                        yield Static("", id="vpn-free-repo-note", classes="hidden")
                        yield Static("", id="vpn-configs-info", classes="modal-desc")

                        with ItemGrid(classes="action-bar", min_column_width=22):
                            yield Button("▶ Connect VPN", variant="success", id="btn-vpn-toggle")
                            yield Button("🌐 Test Free List" if self.vpn_maintenance else "🌐 Free Top 5", id="btn-scan-free")
                            yield Button("📋 Paste / Sub / Import", id="btn-scan-paste")
                            yield Button("📄 Test configs.txt", variant="primary", id="btn-scan-file")
                            yield Button("⚡ Re-Test Top 5", variant="primary", id="btn-vpn-bench")
                            yield Button("🗑 Clear", variant="error", id="btn-vpn-clear")

                        with Vertical(id="scan-progress-box", classes="hidden"):
                            yield Static("Preparing...", id="scan-progress-label")
                            yield ProgressBar(total=100, show_eta=False, id="scan-progress-bar")

                        with Container(id="vpn-view-toggle", classes="hidden"):
                            yield Button("Saved Top 5 Pool", variant="primary", id="btn-view-pool", classes="compact-btn")
                            yield Button("Last Scan Results", id="btn-view-scan", classes="compact-btn")
                            yield Static("Click row to connect", id="vpn-view-hint")

                        yield DataTable(id="vpn-table", cursor_type="row")

                # ---------------- TAB 3: ACCOUNTS ----------------
                with Vertical(id="tab-accounts", classes="tab-page"):
                    with HintVerticalScroll(classes="section-scroll", id="scroll-tab-accounts"):
                        yield Static("Loading account status...", id="acc-header-strip")
                        yield Static("", id="acc-conflict-banner", classes="hidden")
                        yield DataTable(id="acc-table", cursor_type="row")
                        with ItemGrid(classes="action-bar", min_column_width=22):
                            yield Button("⇄ Switch Selected", variant="primary", id="btn-acc-switch")
                            yield Button("+ Add Account", variant="success", id="btn-acc-add")
                            yield Button("🗑 Delete Selected", variant="error", id="btn-acc-delete")
                            yield Button("↻ Refresh", id="btn-acc-refresh")

                # ---------------- TAB 4: DIAGNOSTICS ----------------
                with Vertical(id="tab-diag", classes="tab-page"):
                    with HintVerticalScroll(classes="section-scroll", id="scroll-tab-diag"):
                        with Container(id="diag-grid"):
                            with Vertical(classes="panel-box"):
                                yield Label("🌐 Outbound IP & Endpoint Health", classes="card-title")
                                yield Static("Run a deep check to inspect Exit IP, Gemini API, and Antigravity endpoints.", id="diag-ip-body")
                                with ItemGrid(classes="action-bar", min_column_width=22):
                                    yield Button("🔍 Run Deep Check", variant="primary", id="btn-diag-ip")
                                    yield Button("🌐 Browser Check", id="btn-diag-browser")
                                    yield Button("🔧 Install Xray", id="btn-diag-xray")

                            with Vertical(classes="panel-box"):
                                yield Label("⚙ System & Updates", classes="card-title")
                                yield Static("Loading system details...", id="diag-sys-body")
                                with ItemGrid(classes="action-bar", min_column_width=26):
                                    yield Button("🔄 Check & Apply Update", variant="primary", id="btn-diag-update")

            yield ScrollHintBar("", id="scroll-hint-bar", classes="hidden")

        yield Footer()

    def on_mount(self) -> None:
        vpn_tbl = self.query_one("#vpn-table", DataTable)
        vpn_tbl.add_columns("#", "Role / Status", "CC", "Ping", "Speed", "Proto", "Name / Detail")

        acc_tbl = self.query_one("#acc-table", DataTable)
        acc_tbl.add_columns("#", "State", "Profile", "Email", "Fingerprint")

        dash_acc_tbl = self.query_one("#dash-acc-table", DataTable)
        dash_acc_tbl.add_columns("#", "State", "Profile", "Email")
        self.query_one("#btn-dash-acc-add", Button).tooltip = "Add Account"
        self.query_one("#btn-dash-acc-switch", Button).tooltip = "Switch Selected Account"

        self._apply_responsive_layout(self.size.width, self.size.height)
        self._render_startup_steps()
        self.set_interval(0.15, self._tick_animations)
        self.set_interval(0.65, self._tick_update_blink)
        self.set_interval(5.0, self._poll_account_autosave)
        self._refresh_status_worker(check_update=True)
        if not self.skip_startup:
            self.set_timer(STARTUP_HARD_TIMEOUT_SEC, self._startup_hard_timeout)
            self._run_startup_worker()
        else:
            self._maybe_show_star_prompt()
        self.call_after_refresh(self._update_scroll_hint)

    def on_resize(self, event) -> None:
        self._apply_responsive_layout(event.size.width, event.size.height)
        self.call_after_refresh(self._update_scroll_hint)

    def _apply_responsive_layout(self, width: int, height=None) -> None:
        h = self.size.height if height is None else height
        too_small = width < 36 or (h is not None and h < 10)
        try:
            if too_small:
                self.screen.add_class("too-small")
                try:
                    self.query_one("#too-small-banner", Static).update(
                        f"Terminal too small ({width}x{h})\nResize to >= 36x10"
                    )
                except Exception:
                    pass
                return
            self.screen.remove_class("too-small")
        except Exception:
            pass
        compact = width < 96
        narrow_top = width < 108
        for cid in (
            "#cards-row",
            "#dash-bottom-grid",
            "#nav-bar",
            "#autofix-banner",
            "#vpn-status-strip",
            "#vpn-view-toggle",
        ):
            try:
                w = self.query_one(cid)
                if compact:
                    w.add_class("compact")
                else:
                    w.remove_class("compact")
            except Exception:
                pass
        try:
            top_bar = self.query_one("#top-bar")
            if narrow_top:
                top_bar.add_class("compact")
            else:
                top_bar.remove_class("compact")
        except Exception:
            pass
        try:
            self.query_one(Footer).compact = width < 100
        except Exception:
            pass

    def _active_scroller(self):
        try:
            return self.query_one(f"#scroll-{self.active_tab}", VerticalScroll)
        except Exception:
            return None

    def _active_table(self):
        tbl_id = {
            "tab-vpn": "#vpn-table",
            "tab-accounts": "#acc-table",
            "tab-dashboard": "#dash-acc-table",
        }.get(self.active_tab)
        if not tbl_id:
            return None
        try:
            return self.query_one(tbl_id, DataTable)
        except Exception:
            return None

    def _on_scroll_changed(self, _widget=None) -> None:
        self._update_scroll_hint()

    def _update_scroll_hint(self) -> None:
        try:
            bar = self.query_one("#scroll-hint-bar", ScrollHintBar)
        except Exception:
            return
        if not self._startup_dismissed:
            bar.add_class("hidden")
            return
        vs = self._active_scroller()
        tbl = self._active_table()
        if vs is not None and vs.max_scroll_y > 0:
            bar.remove_class("hidden")
            if vs.scroll_y < vs.max_scroll_y:
                pct = int(round((vs.scroll_y / max(1, vs.max_scroll_y)) * 100))
                bar.remove_class("at-bottom")
                bar.update(
                    f"↓ More content below — Scroll / PgDn or click here to see more ({pct}%)"
                )
            else:
                bar.add_class("at-bottom")
                bar.update("↑ End of page — Scroll / PgUp or click here to return to top")
            return
        if tbl is not None and tbl.max_scroll_y > 0:
            bar.remove_class("hidden")
            if tbl.scroll_y < tbl.max_scroll_y:
                bar.remove_class("at-bottom")
                bar.update(
                    f"↓ More table rows ({tbl.row_count} total) — Use ↑↓ / PgDn or scroll to view"
                )
            else:
                bar.add_class("at-bottom")
                bar.update("↑ End of table — Use ↑↓ / PgUp to scroll up")
            return
        bar.add_class("hidden")

    def _scroll_active_target(self, mode: str) -> None:
        """Scroll the active tab's VerticalScroll (or DataTable fallback) cleanly."""
        for target in (self._active_scroller(), self._active_table()):
            if target is not None and target.max_scroll_y > 0:
                if mode == "down":
                    target.scroll_page_down(animate=False)
                elif mode == "up":
                    target.scroll_page_up(animate=False)
                elif target.scroll_y < target.max_scroll_y:
                    target.scroll_page_down(animate=False)
                else:
                    target.scroll_home(animate=False)
                self.call_after_refresh(self._update_scroll_hint)
                return

    def action_scroll_page_down(self) -> None:
        self._scroll_active_target("down")

    def action_scroll_page_up(self) -> None:
        self._scroll_active_target("up")

    def action_scroll_hint_click(self) -> None:
        self._scroll_active_target("toggle")

    def _tick_animations(self) -> None:
        if not self._startup_dismissed:
            self._spin_idx = (self._spin_idx + 1) % len(self._spinner_frames)
            if any(st == "run" for st, _ in self._startup_steps):
                self._render_startup_steps()

    def _tick_update_blink(self) -> None:
        if self.update_info and self.update_info.get("update_available"):
            self._blink_state = not self._blink_state
            try:
                base_screen = self.screen_stack[0] if self.screen_stack else self
                btn = base_screen.query_one("#update-pill", Button)
            except Exception:
                return
            if self._blink_state:
                btn.add_class("blink-on")
            else:
                btn.remove_class("blink-on")

    def action_switch_tab(self, tab_id: str) -> None:
        if tab_id not in _NAV_PAGES:
            return
        self.active_tab = tab_id
        self.query_one("#main-switcher", ContentSwitcher).current = tab_id
        for pid, bid in _NAV_BTN_MAP.items():
            btn = self.query_one(bid, Button)
            if pid == tab_id:
                btn.add_class("nav-active")
            else:
                btn.remove_class("nav-active")
        self.call_after_refresh(self._update_scroll_hint)

    @on(Button.Pressed, "#nav-dashboard")
    def _nav_dash(self) -> None:
        self.action_switch_tab("tab-dashboard")

    @on(Button.Pressed, "#nav-vpn")
    def _nav_vpn(self) -> None:
        self.action_switch_tab("tab-vpn")

    @on(Button.Pressed, "#nav-accounts")
    def _nav_accounts(self) -> None:
        self.action_switch_tab("tab-accounts")

    @on(Button.Pressed, "#nav-diag")
    def _nav_diag(self) -> None:
        self.action_switch_tab("tab-diag")

    def action_refresh_all(self) -> None:
        if self._refresh_busy:
            self.notify("VPN & status check already in progress...", timeout=2.0)
            return
        self._refresh_busy = True
        for bid in ("#btn-dash-refresh", "#btn-acc-refresh"):
            try:
                btn = self.query_one(bid, Button)
                btn.disabled = True
                btn.label = "↻ Checking..."
            except Exception:
                pass
        try:
            self.query_one("#vpn-health-line", Static).update(
                "[#7dcfff]Health: Checking current VPN / network route...[/#7dcfff]"
            )
        except Exception:
            pass
        try:
            pill = self.query_one("#status-pill", Static)
            pill.remove_class("ok", "warn", "err")
            pill.update("● CHECKING VPN...")
        except Exception:
            pass
        self.notify("Checking current VPN / route & refreshing status...", timeout=2.5)
        self._refresh_status_worker(check_update=False, health=True)

    def action_toggle_proxy(self) -> None:
        self._toggle_proxy_action()

    def action_launch_antigravity(self) -> None:
        self._start_launch_antigravity()

    # ------------------------------------------------------------------
    # Dedicated Startup Gate & Auto-Hide Transition
    # ------------------------------------------------------------------
    def _render_startup_steps(self) -> None:
        spin = self._spinner_frames[self._spin_idx]
        lines = []
        done_count = 0
        for state, label in self._startup_steps:
            if state == "ok":
                done_count += 1
                lines.append(f"[#9ece6a]✓[/#9ece6a] {label}")
            elif state == "warn":
                done_count += 1
                lines.append(f"[#e0af68]![/#e0af68] {label}")
            elif state == "err":
                done_count += 1
                lines.append(f"[#f7768e]✗[/#f7768e] {label}")
            elif state == "run":
                lines.append(f"[#7dcfff]{spin}[/#7dcfff] [bold]{label}...[/bold]")
            else:
                lines.append(f"[#565f89]•[/#565f89] [dim]{label}[/dim]")
        self.query_one("#startup-steps-text", Static).update("\n".join(lines))
        self.query_one("#startup-progress", ProgressBar).update(total=4, progress=done_count)

    def _set_step(self, idx: int, state: str, label: str) -> None:
        self._startup_steps[idx] = (state, label)
        self._render_startup_steps()

    def _finish_startup_gate(self) -> None:
        if self._startup_dismissed:
            self._refresh_all_views()
            return
        self._startup_dismissed = True
        self.query_one("#startup-gate").add_class("hidden")
        self.query_one("#app-shell").remove_class("hidden")
        self._refresh_all_views()
        self._maybe_show_star_prompt()

    def _maybe_show_star_prompt(self) -> None:
        if self._star_prompt_checked:
            return
        self._star_prompt_checked = True
        if _should_show_star_prompt(self.pdir):
            self.call_after_refresh(lambda: self.push_screen(StarSupportModal(self.pdir)))

    def _startup_hard_timeout(self) -> None:
        """Never let a slow/third-party VPN check block the dashboard forever."""
        if self._startup_dismissed:
            return
        for idx, (state, label) in enumerate(list(self._startup_steps)):
            if state in ("pending", "run"):
                self._startup_steps[idx] = ("warn", f"{label} (timed out — continuing)")
        self._render_startup_steps()
        try:
            self.query_one("#startup-subtitle", Static).update(
                "[#e0af68]Some checks took too long — opening Control Center anyway...[/#e0af68]"
            )
        except Exception:
            pass
        self._finish_startup_gate()
        if self.sys_status is None:
            self._refresh_status_worker(check_update=False, health=False)

    @work(thread=True)
    def _run_startup_worker(self) -> None:
        try:
            if agy_vpn.maintenance_mode():
                agy_vpn.disable_for_maintenance(self.pdir)
            else:
                agy_vpn.disable_if_previous_boot(self.pdir)
        except Exception:
            pass

        # Step 0: Preflight
        self.call_from_thread(self._set_step, 0, "run", "Checking environment & conflicting proxies")
        ok_diag = True
        msg_diag = "Environment & preflight checks OK"
        try:
            results = agy_launcher.run_diagnostics(self.preferred_port, self.pdir, start_if_needed=False)
            for r in results:
                if not r.ok and r.issue and r.issue.code not in ("PROXY_NOT_RUNNING",):
                    if r.issue.code == "CONFLICTING_PROXY" and agy_panel.resolve_conflicting_unlockers(
                        self.preferred_port, self.pdir
                    ):
                        continue
                    ok_diag = False
                    msg_diag = f"{r.issue.title_en}: {r.issue.problem_en}"
                    break
        except Exception as exc:
            ok_diag = False
            msg_diag = str(exc)
        self.call_from_thread(self._set_step, 0, "ok" if ok_diag else "err", msg_diag)

        if ok_diag:
            # Step 1: Proxy service
            self.call_from_thread(self._set_step, 1, "run", "Starting local proxy service")
            ok_px, msg_px, port = agy_panel.enable_proxy_service(
                self.preferred_port, pdir=self.pdir, launch_app=False
            )
            self.call_from_thread(self._set_step, 1, "ok" if ok_px else "err", msg_px)

            if ok_px:
                # Step 2: Attach Antigravity
                self.call_from_thread(self._set_step, 2, "run", "Checking & attaching Antigravity")
                ok_att = True
                msg_att = ""
                try:
                    pids = agy_launcher._list_antigravity_pids()
                    app_running = bool(pids)
                    attached = app_running and not bool(agy_launcher.find_unattached_antigravity(self.pdir))
                    if app_running and not attached:
                        args = types.SimpleNamespace(port=self.preferred_port, keep=False, lang="en", no_gui=True)
                        rc = agy_launcher.run_one_click(args)
                        if rc != 0:
                            ok_att = False
                            msg_att = f"Proxy active (:{port}), Antigravity not attached"
                        else:
                            msg_att = f"Re-attached Antigravity on 127.0.0.1:{port}"
                    elif app_running:
                        msg_att = f"Antigravity attached (127.0.0.1:{port})"
                    else:
                        msg_att = f"Proxy ready on 127.0.0.1:{port} (Antigravity not running)"
                except Exception as exc:
                    ok_att = False
                    msg_att = str(exc)
                self.call_from_thread(self._set_step, 2, "ok" if ok_att else "warn", msg_att)

                # Step 3: Restore Built-in VPN (if restarting after update) + IP check
                restore_vpn = (os.environ.pop("AGY_RESTORE_VPN_ON_RESTART", "") or "").strip() == "1"
                if restore_vpn and not agy_vpn.maintenance_mode():
                    try:
                        vst_restore = agy_vpn.load_vpn_state(self.pdir)
                        if vst_restore.get("servers"):
                            self.call_from_thread(
                                self._set_step, 3, "run", "Reconnecting Built-in VPN"
                            )
                            agy_vpn.switch_vpn_server(
                                int(vst_restore.get("active_index") or 0),
                                pdir=self.pdir,
                                preferred_port=self.preferred_port,
                            )
                    except Exception:
                        pass

                self.call_from_thread(self._set_step, 3, "run", "Checking outbound IP & Antigravity endpoints")
                ip_rep = None
                ip_lbl = "Outbound IP check skipped"
                ip_state = "warn"
                try:
                    ip_rep = agy_panel.check_ip_deep(timeout=4.5, pdir=self.pdir)
                    geo = ip_rep.get("geo") or {}
                    ip_s = geo.get("ip") or "unknown"
                    cc_s = geo.get("country_code") or "?"
                    if ip_rep.get("ok"):
                        ip_state = "ok"
                        ip_lbl = f"Exit IP {ip_s} ({cc_s}) — Antigravity & Gemini OK"
                    else:
                        reason = ip_rep.get("antigravity_error") or ip_rep.get("google_error") or "restricted"
                        ip_state = "warn"
                        ip_lbl = f"Exit IP {ip_s} ({cc_s}) — {reason}"
                except Exception as exc:
                    ip_lbl = f"IP check warning: {exc}"

                try:
                    vst = agy_vpn.load_vpn_state(self.pdir)
                    if agy_vpn.maintenance_mode():
                        agy_vpn.disable_for_maintenance(self.pdir)
                        ip_lbl += f" | Built-in VPN: {agy_vpn.MAINTENANCE_LABEL} (disabled)"
                    elif vst.get("servers") and not vst.get("enabled"):
                        ps = agy_vpn.quick_verify_saved_pool(
                            pdir=self.pdir, max_items=5, verify_antigravity=False, timeout=4.0
                        )
                        kept = int(ps.get("kept") or 0)
                        chk = int(ps.get("checked") or 0)
                        if chk > 0:
                            ip_lbl += f" | Saved VPN: {kept}/{chk} reachable"
                except Exception:
                    pass

                self.call_from_thread(self._set_state_fields, ip_rep=ip_rep)
                self.call_from_thread(self._set_step, 3, ip_state, ip_lbl)
            else:
                self.call_from_thread(self._set_step, 2, "warn", "Skipped (proxy did not start)")
                self.call_from_thread(self._set_step, 3, "warn", "Skipped (proxy did not start)")
        else:
            self.call_from_thread(self._set_step, 1, "warn", "Skipped (preflight check failed)")
            self.call_from_thread(self._set_step, 2, "warn", "Skipped")
            self.call_from_thread(self._set_step, 3, "warn", "Skipped")

        # Refresh status completely BEFORE showing the dashboard so cards are never stale
        try:
            agy_panel._auto_save_active_if_needed(self.pdir)
        except Exception:
            pass
        new_sys_status = None
        new_health_verdict = None
        new_doctor_rep = None
        try:
            new_sys_status = agy_panel.collect_system_status(self.preferred_port, self.pdir)
        except Exception:
            pass
        try:
            new_health_verdict = self._health_verdict(new_sys_status, self.ip_rep)
        except Exception:
            new_health_verdict = None
        try:
            new_doctor_rep = agy_accounts.doctor_accounts(pdir=self.pdir)
        except Exception:
            pass
        self.call_from_thread(
            self._set_state_fields,
            sys_status=new_sys_status,
            health_verdict=new_health_verdict,
            doctor_rep=new_doctor_rep,
        )

        self.call_from_thread(
            lambda: self.query_one("#startup-subtitle", Static).update(
                "[#9ece6a]✓ Checks complete — opening Control Center...[/#9ece6a]"
            )
        )
        time.sleep(0.45)
        self.call_from_thread(self._finish_startup_gate)

    # ------------------------------------------------------------------
    # Refresh Data & Render Views
    # ------------------------------------------------------------------
    def _poll_account_autosave(self) -> None:
        if not self._startup_dismissed or self._refresh_busy or self._acc_poll_busy:
            return
        try:
            if isinstance(self.screen, AddAccountModal):
                return
        except Exception:
            pass
        self._acc_poll_busy = True
        self._poll_account_autosave_worker()

    @work(thread=True)
    def _poll_account_autosave_worker(self) -> None:
        try:
            res = agy_panel._auto_save_active_if_needed(self.pdir)
            saved_new = isinstance(res, dict) and res.get("action") == "saved"
            synced = isinstance(res, dict) and res.get("action") == "synced"
            st = agy_panel.collect_system_status(self.preferred_port, self.pdir)
            prev = self.sys_status or {}
            prev_acc = prev.get("active_account") or {}
            curr_acc = st.get("active_account") or {}
            changed = (
                saved_new
                or synced
                or prev_acc.get("signed_in") != curr_acc.get("signed_in")
                or prev_acc.get("email") != curr_acc.get("email")
                or prev_acc.get("fingerprint") != curr_acc.get("fingerprint")
                or prev_acc.get("profile_name") != curr_acc.get("profile_name")
                or len(prev.get("saved_accounts") or []) != len(st.get("saved_accounts") or [])
            )
            if changed:
                try:
                    doc = agy_accounts.doctor_accounts(pdir=self.pdir)
                except Exception:
                    doc = self.doctor_rep
                self.call_from_thread(self._set_state_fields, sys_status=st, doctor_rep=doc)
                self.call_from_thread(self._refresh_all_views)
                if saved_new:
                    label = res.get("email") or res.get("profile_name") or "account"
                    self.call_from_thread(
                        self.notify,
                        f"Auto-saved account '{res.get('profile_name')}' ({label}).",
                        severity="information",
                        timeout=4.0,
                    )
        except Exception:
            pass
        finally:
            self._acc_poll_busy = False

    @work(thread=True)
    def _refresh_status_worker(self, check_update: bool = False, health: bool = False) -> None:
        try:
            try:
                agy_panel._auto_save_active_if_needed(self.pdir)
            except Exception:
                pass
            if health:
                try:
                    rep = agy_panel.check_ip_deep(timeout=6.0, pdir=self.pdir)
                except Exception as exc:
                    rep = {
                        "ok": False,
                        "geo": {},
                        "antigravity_status": "error",
                        "antigravity_error": str(exc),
                        "google_error": str(exc),
                        "warnings": [str(exc)],
                    }
                self.call_from_thread(self._set_state_fields, ip_rep=rep)
                cur_ip_rep = rep
            else:
                cur_ip_rep = self.ip_rep
            try:
                st = agy_panel.collect_system_status(self.preferred_port, self.pdir)
            except Exception:
                st = None
            try:
                doc = agy_accounts.doctor_accounts(pdir=self.pdir)
            except Exception:
                doc = None
            up = self.update_info
            if check_update:
                try:
                    proxy_up = agy_panel._resolve_update_proxy(self.pdir)
                    up = agy_version.check_for_updates(pdir=self.pdir, proxy_url=proxy_up, timeout=2.5)
                except Exception:
                    up = None
            try:
                hv = self._health_verdict(st, cur_ip_rep)
            except Exception:
                hv = None
            self.call_from_thread(
                self._set_state_fields,
                sys_status=st,
                doctor_rep=doc,
                update_info=up,
                health_verdict=hv,
            )
            if health and hv:
                verdict = hv
                self.call_from_thread(
                    self.notify,
                    verdict["text"],
                    severity=verdict["severity"],
                    timeout=6.0,
                )
        finally:
            if health:
                self._refresh_busy = False
            self.call_from_thread(self._refresh_all_views)

    def _health_verdict(self, st, rep):
        """Return a clear human verdict on whether the current VPN/route is good or not."""
        if not st:
            return None
        if rep is None:
            return {
                "state": "unknown",
                "severity": "warning",
                "text": "VPN / Route: not checked yet — press Refresh to test your VPN.",
            }
        geo = rep.get("geo") or {}
        ip_s = geo.get("ip") or "?"
        cc_s = geo.get("country_code") or "?"
        ip_cc = f"{ip_s} ({cc_s})" if ip_s != "?" else "IP unknown"
        ms_s = f", {rep['google_ms']}ms" if rep.get("google_ms") is not None else ""
        route_used = rep.get("proxy_used") or "direct"
        if "System Proxy" in route_used:
            route_tag = "System Proxy"
        elif "Built-in VPN" in route_used:
            route_tag = "Built-in VPN"
        else:
            route_tag = "Current VPN / Network"
        route_ok = bool(rep.get("ok"))
        warnings = rep.get("warnings") or []

        vst = st.get("vpn_state") or {}
        vrt = st.get("vpn_runtime") or {}
        enabled = bool(vst.get("enabled"))
        connected = vrt.get("status") == "connected"
        name = vrt.get("active_name") or ""

        if not agy_vpn.maintenance_mode() and enabled:
            if not connected:
                return {
                    "state": "err",
                    "severity": "error",
                    "text": f"VPN NOT GOOD ✖ — enabled but tunnel is disconnected ({ip_cc}).",
                }
            if not route_ok:
                reason = rep.get("antigravity_error") or rep.get("google_error") or (warnings[0] if warnings else "blocked")
                return {
                    "state": "warn",
                    "severity": "warning",
                    "text": f"VPN NOT GOOD ✖ — {name or 'server'} ({ip_cc}) · {reason}",
                }
            return {
                "state": "ok",
                "severity": "information",
                "text": f"VPN GOOD ✔ — {name or 'connected'} ({ip_cc}{ms_s}) · Antigravity & Gemini OK",
            }

        if route_ok:
            if warnings:
                return {
                    "state": "warn",
                    "severity": "warning",
                    "text": f"{route_tag}: USABLE ✔ — {ip_cc}{ms_s} · Antigravity OK ({warnings[0]})",
                }
            return {
                "state": "ok",
                "severity": "information",
                "text": f"{route_tag}: GOOD ✔ — {ip_cc}{ms_s} · Antigravity & Gemini OK",
            }

        reason = (
            rep.get("antigravity_error")
            or rep.get("google_error")
            or (warnings[0] if warnings else "")
            or "blocked or unreachable"
        )
        return {
            "state": "err",
            "severity": "error",
            "text": f"{route_tag}: NOT GOOD ✖ — {ip_cc} · {reason}",
        }

    def _refresh_all_views(self) -> None:
        st = self.sys_status
        if not st:
            return

        # Top pill & blinking update badge
        pill = self.query_one("#status-pill", Static)
        pill.remove_class("ok", "warn", "err")
        if st["proxy_running"] and self.ip_rep is None:
            pill.update(f"● ONLINE :{st['proxy_port']}")
            pill.add_class("ok")
        elif st["proxy_running"] and self.ip_rep.get("ok"):
            pill.update(f"● VPN GOOD :{st['proxy_port']}")
            pill.add_class("ok")
        elif st["proxy_running"]:
            pill.update("● NEEDS VPN / BAD ROUTE")
            pill.add_class("err")
        else:
            pill.update("● STOPPED")
            pill.add_class("err")

        for bid in ("#btn-dash-refresh", "#btn-acc-refresh"):
            try:
                btn = self.query_one(bid, Button)
                btn.disabled = self._refresh_busy
                btn.label = "↻ Checking..." if self._refresh_busy else "↻ Refresh"
            except Exception:
                pass

        up_btn = self.query_one("#update-pill", Button)
        if self.update_info and self.update_info.get("update_available"):
            up_btn.label = f"🔔 Update v{self.update_info.get('latest', '?')}!"
            up_btn.remove_class("hidden")
        else:
            up_btn.add_class("hidden")
            up_btn.remove_class("blink-on")

        # Nav Bar live badges
        vst = st.get("vpn_state") or {}
        if self.vpn_maintenance:
            self.query_one("#nav-vpn", Button).label = "2 · Config Checker (VPN: Maint.)"
        else:
            vpn_badge = "ON" if vst.get("enabled") else "OFF"
            self.query_one("#nav-vpn", Button).label = f"2 · VPN & Scanner ({vpn_badge})"
        acc_n = len(st.get("saved_accounts") or [])
        self.query_one("#nav-accounts", Button).label = f"3 · Accounts ({acc_n})"

        # Maintenance banners are controlled by the current mode
        for banner_id in ("#dash-maint-banner", "#vpn-maint-banner"):
            try:
                banner_el = self.query_one(banner_id)
                if agy_vpn.maintenance_mode():
                    banner_el.remove_class("hidden")
                else:
                    banner_el.add_class("hidden")
            except Exception:
                pass

        # Auto-fix banner (never offer VPN auto-connect while under repair)
        banner = self.query_one("#autofix-banner")
        if agy_vpn.maintenance_mode():
            banner.add_class("hidden")
        elif self.ip_rep is not None and not self.ip_rep.get("ok"):
            geo = self.ip_rep.get("geo") or {}
            reason = (
                self.ip_rep.get("antigravity_error")
                or self.ip_rep.get("google_error")
                or "Connection restricted"
            )
            self.query_one("#autofix-text", Static).update(
                f"⚠ Antigravity route blocked ({geo.get('ip', '?')} {geo.get('country_code', '?')} — {reason}). "
                "Click Auto-Fix VPN to scan & connect automatically."
            )
            banner.remove_class("hidden")
        else:
            banner.add_class("hidden")

        # Dashboard Cards
        px_line = (
            f"[#9ece6a]ACTIVE[/#9ece6a] (127.0.0.1:{st['proxy_port']})"
            if st["proxy_running"]
            else "[#f7768e]STOPPED[/#f7768e]"
        )
        svc_line = (
            f"[#9ece6a]Enabled[/#9ece6a] ({st['service_kind']})"
            if st["service_enabled"]
            else f"[#565f89]On-demand[/#565f89] ({st['service_kind']})"
        )
        if not st["app_running"]:
            app_line = "[#565f89]Not running[/#565f89]"
        elif st["app_attached"]:
            app_line = "[#9ece6a]Attached[/#9ece6a]"
        else:
            app_line = "[#e0af68]Running without proxy[/#e0af68]"
        self.query_one("#card-proxy-body", Static).update(
            f"Proxy: {px_line}\nAuto-Start: {svc_line}\nAntigravity: {app_line}"
        )

        # VPN & IP Card
        vrt = st.get("vpn_runtime") or {}
        v_servers = vst.get("servers") or []
        maint_now = agy_vpn.maintenance_mode()
        if maint_now:
            vpn_line = f"[#e0af68]{agy_vpn.MAINTENANCE_LABEL}[/#e0af68] (Built-in VPN disabled)"
        elif vst.get("enabled"):
            v_idx = int(vst.get("active_index") or 0)
            asrv = v_servers[v_idx] if 0 <= v_idx < len(v_servers) else {}
            v_name = vrt.get("active_name") or asrv.get("name") or "Active"
            v_cc = vrt.get("active_cc") or asrv.get("country_code") or "?"
            v_spd = agy_vpn.format_speed(vrt.get("active_speed_kbps") or asrv.get("speed_kbps") or 0)
            v_ms = vrt.get("active_ping_ms") or asrv.get("ping_ms") or 0
            vpn_line = f"[#9ece6a]ON[/#9ece6a] — {v_name} ({v_cc}) · {v_spd}" + (f", {v_ms}ms" if v_ms else "")
        elif v_servers:
            vpn_line = f"[#e0af68]OFF[/#e0af68] ({len(v_servers)} server(s) saved)"
        else:
            vpn_line = "[#565f89]OFF (not configured)[/#565f89]"

        if self.ip_rep is None:
            ip_line = "[#565f89]Not checked yet (press Refresh)[/#565f89]"
        else:
            geo = self.ip_rep.get("geo") or {}
            ip_s = geo.get("ip") or "-"
            cc_s = geo.get("country_code") or "-"
            if self.ip_rep.get("ok"):
                ms_s = f"{self.ip_rep['google_ms']}ms" if self.ip_rep.get("google_ms") is not None else "-"
                ip_line = f"[#9ece6a]{ip_s} ({cc_s}) · GOOD ({ms_s})[/#9ece6a]"
            else:
                bad_why = (
                    self.ip_rep.get("antigravity_error")
                    or self.ip_rep.get("google_error")
                    or "Restricted"
                )
                ip_line = f"[#f7768e]{ip_s} ({cc_s}) · NOT GOOD ({bad_why[:28]})[/#f7768e]"
        bkp_n = max(0, len(v_servers) - 1) if v_servers else 0
        route_note = (
            f"Backups: {bkp_n} failover server(s)"
            if not maint_now
            else "Status: Config Checker active"
        )
        self.query_one("#card-vpn-body", Static).update(
            f"VPN: {vpn_line}\nExit IP: {ip_line}\n{route_note}"
        )

        # Account Card
        acc = st["active_account"]
        saved_n = len(st["saved_accounts"])
        if acc["signed_in"]:
            em = acc["email"] or f"fp:{acc['fingerprint'][:10]}"
            prof = acc["profile_name"] or "unsaved"
            acc_line = f"[#7dcfff]{em}[/#7dcfff]\nProfile: [bold]{prof}[/bold]\nSaved Accounts: {saved_n}"
        else:
            acc_line = f"[#e0af68]Not signed in[/#e0af68]\nProfile: -\nSaved Accounts: {saved_n}"
        self.query_one("#card-account-body", Static).update(acc_line)

        # Dashboard Quick Account Switcher Table
        dash_tbl = self.query_one("#dash-acc-table", DataTable)
        prev_dash_row = dash_tbl.cursor_row
        dash_tbl.clear()
        for i, item in enumerate(st["saved_accounts"], 1):
            st_txt = Text("★ ACTIVE", style="bold #9ece6a") if item.get("active") else Text("Saved", style="#737aa2")
            dash_tbl.add_row(
                str(i),
                st_txt,
                _safe_str(item.get("name")),
                _safe_str(item.get("email"), "(token)"),
                key=item.get("name") or str(i),
            )
        if dash_tbl.row_count > 0 and 0 <= prev_dash_row < dash_tbl.row_count:
            dash_tbl.move_cursor(row=prev_dash_row)
        self.query_one("#btn-dash-acc-switch", Button).disabled = not bool(st["saved_accounts"])

        # Dashboard Quick VPN Power Circle & Status
        pwr_btn = self.query_one("#btn-dash-vpn-power", Button)
        pwr_btn.remove_class("vpn-on", "vpn-busy", "vpn-repair")
        health_txt = (self.health_verdict or {}).get("text") or ""
        if self.scan_busy:
            pwr_btn.label = "⟳\nWORKING"
            pwr_btn.add_class("vpn-busy")
            self.query_one("#dash-vpn-status", Static).update("Scanning & testing configs (VPN connection disabled)...")
        elif maint_now:
            pwr_btn.label = "🛠\nUNDER\nMAINT."
            pwr_btn.add_class("vpn-repair")
            pwr_btn.disabled = True
            self.query_one("#dash-vpn-status", Static).update(
                f"[#e0af68]🛠 {agy_vpn.MAINTENANCE_LABEL}[/#e0af68] — VPN disabled.\n"
                + (health_txt or "Put configs in configs.txt or Import File to test.")
            )
        elif vst.get("enabled"):
            pwr_btn.disabled = False
            pwr_btn.label = "⏻\nON"
            pwr_btn.add_class("vpn-on")
            self.query_one("#dash-vpn-status", Static).update(
                f"[#9ece6a]● Connected:[/#9ece6a] {v_name} ({v_cc}) · {v_spd}"
                + (f", {v_ms}ms" if v_ms else "")
                + (f"\n{health_txt}" if health_txt else "")
            )
        elif v_servers:
            pwr_btn.disabled = False
            pwr_btn.label = "⏻\nOFF"
            self.query_one("#dash-vpn-status", Static).update(
                f"[#e0af68]● Standby:[/#e0af68] {len(v_servers)} server(s) ready · Click ⏻ to connect"
                + (f"\n{health_txt}" if health_txt else "")
            )
        else:
            pwr_btn.disabled = False
            pwr_btn.label = "⏻\nOFF"
            self.query_one("#dash-vpn-status", Static).update(
                "Click ⏻ or choose Free / Sub / configs.txt below"
                + (f"\n{health_txt}" if health_txt else "")
            )

        _, cfg_count_d, _ = agy_panel._resolve_configs_file(self.pdir)
        self.query_one("#btn-dash-vpn-file", Button).label = f"📄 configs.txt ({cfg_count_d})"

        # Dashboard Launch Antigravity Button
        lbtn = self.query_one("#btn-dash-launch", Button)
        lbtn.disabled = self._launch_busy
        if self._launch_busy:
            lbtn.label = "⟳ Launching..."
            lbtn.variant = "primary"
        elif st["app_running"] and not st["app_attached"]:
            lbtn.label = "🚀 Attach & Relaunch"
            lbtn.variant = "warning"
        elif st["app_running"]:
            lbtn.label = "↻ Relaunch Antigravity"
            lbtn.variant = "primary"
        else:
            lbtn.label = "🚀 Launch Antigravity"
            lbtn.variant = "primary"

        # Dashboard Proxy Button
        is_on = st["proxy_running"] or st["service_enabled"]
        pbtn = self.query_one("#btn-dash-proxy", Button)
        if is_on:
            pbtn.label = "■ Disable Proxy"
            pbtn.variant = "error"
        else:
            pbtn.label = "▶ Enable Proxy & Attach"
            pbtn.variant = "success"

        self._render_vpn_tab(st)
        self._render_accounts_tab(st)
        self._render_diagnostics_tab(st)
        self.call_after_refresh(self._update_scroll_hint)

    def _render_vpn_tab(self, st) -> None:
        vst = st.get("vpn_state") or {}
        vrt = st.get("vpn_runtime") or {}
        servers = vst.get("servers") or []
        active_idx = int(vst.get("active_index") or 0)
        vpn_enabled = bool(vst.get("enabled"))
        maint_now = agy_vpn.maintenance_mode()

        asrv = servers[active_idx] if 0 <= active_idx < len(servers) else {}
        aname = vrt.get("active_name") or asrv.get("name") or (f"#{active_idx + 1}" if servers else "")
        if maint_now:
            v_txt = (
                f"[#e0af68]🛠 {agy_vpn.MAINTENANCE_LABEL}[/#e0af68] — Built-in VPN disabled "
                f"({len(servers)} saved server(s); scanner active)"
            )
        elif vpn_enabled:
            v_txt = f"[#9ece6a]● ON[/#9ece6a] — [bold]{aname}[/bold]"
            sw_c = int(vrt.get("switch_count") or 0)
            if sw_c > 0:
                v_txt += f"  [dim](Failovers: {sw_c})[/dim]"
        elif servers:
            v_txt = f"[#e0af68]● OFF[/#e0af68] ({len(servers)} saved server(s) ready)"
        else:
            v_txt = "[#565f89]● OFF[/#565f89] (no saved servers — click Free or Paste / Sub)"

        self.query_one("#vpn-status-text", Static).update(v_txt)

        verdict = self.health_verdict or {}
        if verdict.get("text"):
            color = {"ok": "#9ece6a", "warn": "#e0af68", "err": "#f7768e"}.get(verdict.get("state"), "#a9b1d6")
            self.query_one("#vpn-health-line", Static).update(f"[{color}]Health: {verdict['text']}[/{color}]")
        else:
            self.query_one("#vpn-health-line", Static).update(
                "[#565f89]Health: not checked yet — press Refresh or Check IP.[/#565f89]"
            )

        try:
            free_note = self.query_one("#vpn-free-repo-note", Static)
            if vst.get("config_source") == "free" and (servers or vpn_enabled):
                free_note.update(
                    f"🌐 Free configs powered by [bold #7dcfff]{FREE_CONFIG_REPO_URL}[/bold #7dcfff] — "
                    "if you find them useful, please support & star their repo!"
                )
                free_note.remove_class("hidden")
            else:
                free_note.update("")
                free_note.add_class("hidden")
        except Exception:
            pass

        tbtn = self.query_one("#btn-vpn-toggle", Button)
        if maint_now:
            tbtn.label = f"🛠 {agy_vpn.MAINTENANCE_LABEL}"
            tbtn.variant = "default"
            tbtn.disabled = True
        elif vpn_enabled:
            tbtn.label = "■ Turn OFF"
            tbtn.variant = "error"
            tbtn.disabled = False
        elif servers:
            tbtn.label = f"▶ Connect #{active_idx + 1}"
            tbtn.variant = "success"
            tbtn.disabled = False
        else:
            tbtn.label = "▶ Connect"
            tbtn.variant = "success"
            tbtn.disabled = True

        self.query_one("#btn-vpn-bench", Button).disabled = maint_now or not bool(servers)
        self.query_one("#btn-vpn-clear", Button).disabled = not bool(servers)
        active_cfg_t, cfg_count_t, _ = agy_panel._resolve_configs_file(self.pdir)
        try:
            self.query_one("#btn-scan-file", Button).label = f"📄 Test configs.txt ({cfg_count_t})"
        except Exception:
            pass
        try:
            self.query_one("#vpn-configs-info", Static).update(
                f"Configs File: [bold]{active_cfg_t}[/bold] ({cfg_count_t} link(s)) — "
                "Drop/save configs here or use Import File to test directly from file."
            )
        except Exception:
            pass

        toggle_bar = self.query_one("#vpn-view-toggle")
        if self.last_scan_results:
            toggle_bar.remove_class("hidden")
        else:
            toggle_bar.add_class("hidden")

        btn_pool = self.query_one("#btn-view-pool", Button)
        btn_scan = self.query_one("#btn-view-scan", Button)
        if self.vpn_table_mode == "scan" and self.last_scan_results:
            btn_pool.variant = "default"
            btn_scan.variant = "primary"
            self.query_one("#vpn-view-hint", Static).update(
                f"Showing {len(self.last_scan_results)} scan result(s) · "
                + ("Test only (VPN Under Maintenance)" if maint_now else "Click row to connect")
            )
            self._populate_scan_table()
        else:
            self.vpn_table_mode = "pool"
            btn_pool.variant = "primary"
            btn_scan.variant = "default"
            self.query_one("#vpn-view-hint", Static).update(
                f"Showing {len(servers)} saved server(s) · "
                + ("Switch disabled (VPN Under Maintenance)" if maint_now else "Click row to switch")
            )
            self._populate_pool_table(servers, active_idx, vpn_enabled)

    def _populate_pool_table(self, servers, active_idx, enabled) -> None:
        tbl = self.query_one("#vpn-table", DataTable)
        prev_row = tbl.cursor_row
        tbl.clear()
        bkp = 0
        for idx, srv in enumerate(servers):
            if idx == active_idx and enabled:
                role = Text("ACTIVE", style="bold #9ece6a")
            elif idx == active_idx:
                role = Text("STANDBY", style="bold #7dcfff")
            else:
                bkp += 1
                role = Text(f"Backup {bkp}", style="#737aa2")
            cc = _safe_str(srv.get("country_code"))
            ms = int(srv.get("ping_ms") or 0)
            ping_s = f"{ms}ms" if ms > 0 else "-"
            spd_s = agy_vpn.format_speed(srv.get("speed_kbps"))
            proto = _safe_str(srv.get("protocol"))
            name = _safe_str(srv.get("name") or srv.get("ip"))[:42]
            tbl.add_row(str(idx + 1), role, cc, ping_s, spd_s, proto, name, key=f"pool:{idx}")
        if tbl.row_count > 0 and 0 <= prev_row < tbl.row_count:
            tbl.move_cursor(row=prev_row)

    def _populate_scan_table(self) -> None:
        tbl = self.query_one("#vpn-table", DataTable)
        prev_row = tbl.cursor_row
        tbl.clear()
        for idx, r in enumerate(self.last_scan_results):
            st_u = (r.status or "error").upper()
            if r.status == "ok":
                badge = Text("OK", style="bold #9ece6a")
            elif r.status == "reachable":
                badge = Text("REACH", style="bold #7dcfff")
            elif r.status == "blocked":
                badge = Text("BLOCKED", style="bold #f7768e")
            else:
                badge = Text(st_u[:8], style="bold #e0af68")
            cc = _safe_str(r.country_code)
            ping_s = f"{r.ms}ms" if r.ms > 0 else "-"
            spd_val = float(getattr(r, "speed_kbps", 0.0) or 0.0)
            spd_s = agy_vpn.format_speed(spd_val) if spd_val > 0 else "-"
            proto = _safe_str(getattr(r, "protocol", "-"))
            detail = r.err if r.err else _safe_str(r.name or r.ip)
            tbl.add_row(str(idx + 1), badge, cc, ping_s, spd_s, proto, detail[:42], key=f"scan:{idx}")
        if tbl.row_count > 0 and 0 <= prev_row < tbl.row_count:
            tbl.move_cursor(row=prev_row)

    def _render_accounts_tab(self, st) -> None:
        acc = st["active_account"]
        items = st["saved_accounts"]
        if acc["signed_in"]:
            lbl = acc["email"] or f"fp:{acc['fingerprint'][:10]}"
            prof = acc["profile_name"] or "unsaved"
            self.query_one("#acc-header-strip", Static).update(
                f"Active Session: [#7dcfff]{lbl}[/#7dcfff]  ([bold]{prof}[/bold])  ·  {len(items)} saved account(s)"
            )
        else:
            self.query_one("#acc-header-strip", Static).update(
                f"Active Session: [#e0af68]Not signed in[/#e0af68]  ·  {len(items)} saved account(s)"
            )

        cbanner = self.query_one("#acc-conflict-banner", Static)
        if self.doctor_rep and self.doctor_rep.get("conflict"):
            emails = ", ".join(self.doctor_rep.get("unique_emails") or [])
            cbanner.update(f"⚠ Identity store conflict detected ({emails}). Switching or re-saving will unify stores.")
            cbanner.remove_class("hidden")
        else:
            cbanner.add_class("hidden")

        tbl = self.query_one("#acc-table", DataTable)
        prev_row = tbl.cursor_row
        tbl.clear()
        for i, item in enumerate(items, 1):
            state_txt = Text("★ ACTIVE", style="bold #9ece6a") if item.get("active") else Text("Saved", style="#737aa2")
            tbl.add_row(
                str(i),
                state_txt,
                _safe_str(item.get("name")),
                _safe_str(item.get("email"), "(token)"),
                _safe_str(item.get("fingerprint_short")),
                key=item.get("name") or str(i),
            )
        if tbl.row_count > 0 and 0 <= prev_row < tbl.row_count:
            tbl.move_cursor(row=prev_row)

        has_items = bool(items)
        self.query_one("#btn-acc-switch", Button).disabled = not has_items
        self.query_one("#btn-acc-delete", Button).disabled = not has_items

    def _render_diagnostics_tab(self, st) -> None:
        if self.ip_rep is None:
            self.query_one("#diag-ip-body", Static).update(
                "No IP check run yet in this session.\nClick [bold]Run Deep Check[/bold] below."
            )
        else:
            rep = self.ip_rep
            geo = rep.get("geo") or {}
            lines = [f"Route      : {rep.get('proxy_used') or 'direct'}"]
            if geo:
                lines.append(f"Exit IP    : [#7dcfff]{geo.get('ip')}[/#7dcfff]")
                lines.append(f"Location   : {geo.get('country', '?')} ({geo.get('country_code', '?')}), {geo.get('city', '-')}")
                lines.append(f"ISP / Org  : {geo.get('isp', '-')}")
            else:
                lines.append(f"Exit IP    : [#f7768e]Failed[/#f7768e] ({rep.get('geo_error') or 'error'})")
            if rep.get("google_ok"):
                lat = f"{rep['google_ms']}ms" if rep.get("google_ms") is not None else "-"
                lines.append(f"Gemini API : [#9ece6a]Reachable[/#9ece6a] ({lat})")
            else:
                lines.append(f"Gemini API : [#f7768e]Failed[/#f7768e] ({rep.get('google_error') or 'timeout'})")
            ag_st = rep.get("antigravity_status") or "-"
            if ag_st == "ok":
                lines.append("Antigravity: [#9ece6a]OK (all 4 endpoints)[/#9ece6a]")
            elif ag_st == "blocked":
                lines.append(f"Antigravity: [#f7768e]BLOCKED[/#f7768e] — {rep.get('antigravity_error', '')}")
            else:
                lines.append(f"Antigravity: [#e0af68]{ag_st}[/#e0af68] — {rep.get('antigravity_error', '')}")
            if rep.get("warnings"):
                for w in rep["warnings"]:
                    lines.append(f"[#e0af68]! {w}[/#e0af68]")
            self.query_one("#diag-ip-body", Static).update("\n".join(lines))

        ca_txt = "[#9ece6a]Ready[/#9ece6a]" if st["ca_ready"] else "[#e0af68]Not generated yet[/#e0af68]"
        xray_p = agy_checker.find_xray_binary(self.pdir)
        xray_txt = "[#9ece6a]Installed[/#9ece6a]" if xray_p else "[#e0af68]Missing[/#e0af68]"
        up_txt = f"[#9ece6a]{st['upstream_summary']}[/#9ece6a]" if st["upstream_ok"] else f"[#f7768e]{st['upstream_summary']}[/#f7768e]"
        ver_txt = f"v{agy_version.VERSION}"
        if self.update_info and self.update_info.get("update_available"):
            ver_txt += f"  [#e0af68](v{self.update_info['latest']} available!)[/#e0af68]"
        self.query_one("#diag-sys-body", Static).update(
            f"Version    : {ver_txt}\n"
            f"Proxy Port : 127.0.0.1:{st['proxy_port']}\n"
            f"Auto-Start : {st['service_kind']} ({'enabled' if st['service_enabled'] else 'on-demand'})\n"
            f"CA Cert    : {ca_txt}\n"
            f"Upstream   : {up_txt}\n"
            f"Xray-core  : {xray_txt}\n"
            f"Config Dir : {self.pdir}"
        )
        self.query_one("#btn-diag-browser", Button).disabled = not agy_browser_region.has_browser_session(self.pdir)

    # ------------------------------------------------------------------
    # Dashboard Actions (including Quick Account Switcher)
    # ------------------------------------------------------------------
    @on(Button.Pressed, "#btn-dash-refresh")
    def _on_dash_refresh(self) -> None:
        self.action_refresh_all()

    @on(Button.Pressed, "#btn-dash-launch")
    def _on_dash_launch(self) -> None:
        self._start_launch_antigravity()

    def _start_launch_antigravity(self) -> None:
        if self._launch_busy:
            self.notify("Antigravity is already launching...", severity="warning")
            return
        self._launch_busy = True
        try:
            lbtn = self.query_one("#btn-dash-launch", Button)
            lbtn.disabled = True
            lbtn.label = "⟳ Launching..."
        except Exception:
            pass
        self.notify("Launching Antigravity with proxy...", timeout=2.5)
        self._launch_antigravity_action()

    @work(thread=True)
    def _launch_antigravity_action(self) -> None:
        try:
            ok, msg = agy_panel.launch_antigravity_with_proxy(self.preferred_port, pdir=self.pdir)
            self.call_from_thread(self.notify, msg, severity="information" if ok else "error", timeout=4.5)
        except Exception as exc:
            self.call_from_thread(self.notify, f"Launch failed: {exc}", severity="error", timeout=4.5)
        finally:
            self._launch_busy = False
            self.call_from_thread(self._refresh_status_worker, False)

    @on(Button.Pressed, "#btn-dash-proxy")
    def _on_dash_proxy(self) -> None:
        self._toggle_proxy_action()

    @work(thread=True)
    def _toggle_proxy_action(self) -> None:
        st = self.sys_status or agy_panel.collect_system_status(self.preferred_port, self.pdir)
        is_on = st["proxy_running"] or st["service_enabled"]
        if is_on:
            ok, msg = agy_panel.disable_proxy_service(self.preferred_port, pdir=self.pdir)
            self.call_from_thread(self.notify, msg, severity="information" if ok else "warning")
        else:
            ok, msg = agy_panel.auto_startup_connect(self.preferred_port, pdir=self.pdir)
            self.call_from_thread(self.notify, msg, severity="information" if ok else "error")
        self.call_from_thread(self._refresh_status_worker, False)

    @on(Button.Pressed, "#btn-dash-ip")
    def _on_dash_ip(self) -> None:
        self.notify("Checking IP & Antigravity endpoints...", timeout=2.0)
        self._run_ip_check(check_browser=False)

    @on(Button.Pressed, "#btn-banner-autofix")
    def _on_dash_autofix(self) -> None:
        if self._block_if_maintenance():
            return
        self._run_autofix_worker()

    def _block_if_maintenance(self, action: str = "connect") -> bool:
        if not agy_vpn.maintenance_mode():
            return False
        self.notify(
            f"Built-in VPN {agy_vpn.MAINTENANCE_LABEL} — {action} is disabled. "
            "Scanning/testing configs still works.",
            severity="warning",
            timeout=4.5,
        )
        return True

    @on(Button.Pressed, "#btn-dash-vpn-power")
    def _on_dash_vpn_power(self) -> None:
        if self.scan_busy:
            self.notify("VPN scan already in progress...", severity="warning")
            return
        if self._block_if_maintenance("VPN connect"):
            return
        vst = agy_vpn.load_vpn_state(self.pdir)
        if vst.get("enabled") or (vst.get("servers") or []):
            self._toggle_vpn_worker()
        else:
            self._run_autofix_worker()

    @on(Button.Pressed, "#btn-dash-vpn-free")
    def _on_dash_vpn_free(self) -> None:
        self._on_scan_free()

    @on(Button.Pressed, "#btn-dash-vpn-paste")
    def _on_dash_vpn_paste(self) -> None:
        self._open_paste_modal()

    @on(Button.Pressed, "#btn-dash-vpn-file")
    def _on_dash_vpn_file(self) -> None:
        self._scan_configs_file_action()

    @on(Button.Pressed, "#btn-dash-acc-switch")
    def _on_dash_acc_switch(self) -> None:
        name = self._selected_account_name("#dash-acc-table")
        if not name:
            self.notify("Select an account row first.", severity="warning")
            return
        self._switch_account_worker(name)

    @on(DataTable.RowSelected, "#dash-acc-table")
    def _on_dash_acc_row_selected(self, event: DataTable.RowSelected) -> None:
        name = str(event.row_key.value or "")
        if name:
            self._switch_account_worker(name)

    @on(Button.Pressed, "#btn-dash-acc-add")
    def _on_dash_acc_add(self) -> None:
        self._on_acc_add()

    @work(thread=True)
    def _run_ip_check(self, check_browser: bool = False) -> None:
        try:
            rep = agy_panel.check_ip_deep(check_browser=check_browser, pdir=self.pdir)
            self.call_from_thread(self._set_state_fields, ip_rep=rep)
            geo = rep.get("geo") or {}
            ip_s = geo.get("ip") or "-"
            cc_s = geo.get("country_code") or "?"
            if rep.get("ok"):
                msg = f"VPN / Route GOOD ✔ — {ip_s} ({cc_s}) · Antigravity & Gemini OK"
                sev = "information"
            else:
                reason = rep.get("antigravity_error") or rep.get("google_error") or "Restricted"
                msg = f"VPN / Route NOT GOOD ✖ — {ip_s} ({cc_s}) · {reason}"
                sev = "error"
            self.call_from_thread(self.notify, msg, severity=sev, timeout=5.0)
        except Exception as exc:
            self.call_from_thread(
                self._set_state_fields,
                ip_rep={
                    "ok": False,
                    "geo": {},
                    "antigravity_status": "error",
                    "antigravity_error": str(exc),
                    "google_error": str(exc),
                    "warnings": [str(exc)],
                },
            )
            self.call_from_thread(self.notify, f"VPN / IP check failed: {exc}", severity="error", timeout=5.0)
        self.call_from_thread(self._refresh_status_worker, False)

    # ------------------------------------------------------------------
    # VPN & Scanner Actions
    # ------------------------------------------------------------------
    def _show_scan_progress(self, label: str, progress: float = 0, total: float = 100) -> None:
        tot = max(1, total)
        box = self.query_one("#scan-progress-box")
        box.remove_class("hidden")
        self.query_one("#scan-progress-label", Static).update(label)
        self.query_one("#scan-progress-bar", ProgressBar).update(total=tot, progress=progress)

        dbox = self.query_one("#dash-vpn-progress-box")
        dbox.remove_class("hidden")
        self.query_one("#dash-vpn-progress-lbl", Static).update(label)
        self.query_one("#dash-vpn-progress-bar", ProgressBar).update(total=tot, progress=progress)

        pwr = self.query_one("#btn-dash-vpn-power", Button)
        pwr.remove_class("vpn-on")
        pwr.add_class("vpn-busy")
        pwr.label = "⟳\nWORKING"

    def _hide_scan_progress(self) -> None:
        self.query_one("#scan-progress-box").add_class("hidden")
        self.query_one("#dash-vpn-progress-box").add_class("hidden")

    @on(Switch.Changed, "#switch-dpi")
    def _on_dpi_changed(self, event: Switch.Changed) -> None:
        self.scanner_cfg["anti_dpi"] = bool(event.value)
        try:
            vst = agy_vpn.load_vpn_state(self.pdir)
            if vst.get("anti_dpi") != self.scanner_cfg["anti_dpi"]:
                vst["anti_dpi"] = self.scanner_cfg["anti_dpi"]
                agy_vpn.save_vpn_state(vst, pdir=self.pdir)
                if vst.get("enabled") and not agy_vpn.maintenance_mode():
                    agy_vpn.sync_proxy_daemon(preferred_port=self.preferred_port, pdir=self.pdir)
        except Exception:
            pass

    @on(Button.Pressed, "#btn-view-pool")
    def _on_view_pool(self) -> None:
        self.vpn_table_mode = "pool"
        if self.sys_status:
            self._render_vpn_tab(self.sys_status)

    @on(Button.Pressed, "#btn-view-scan")
    def _on_view_scan(self) -> None:
        if not self.last_scan_results:
            self.notify("No scan results yet. Run a scan first.", severity="warning")
            return
        self.vpn_table_mode = "scan"
        if self.sys_status:
            self._render_vpn_tab(self.sys_status)

    @on(Button.Pressed, "#btn-vpn-toggle")
    def _on_vpn_toggle(self) -> None:
        if self._block_if_maintenance("VPN connect"):
            return
        self._toggle_vpn_worker()

    @work(thread=True)
    def _toggle_vpn_worker(self) -> None:
        if agy_vpn.maintenance_mode():
            self.call_from_thread(self.notify, agy_vpn.MAINTENANCE_MESSAGE_EN, severity="warning")
            return
        vst = agy_vpn.load_vpn_state(self.pdir)
        servers = vst.get("servers") or []
        if vst.get("enabled"):
            ok, msg = agy_vpn.disable_builtin_vpn(pdir=self.pdir, preferred_port=self.preferred_port)
            self.call_from_thread(self._set_state_fields, ip_rep=None)
            self.call_from_thread(self.notify, msg, severity="information" if ok else "warning")
        elif servers:
            idx = int(vst.get("active_index") or 0)
            self.call_from_thread(self._show_scan_progress, f"Connecting to #{idx + 1}...", 50, 100)
            ok, msg, _ = agy_vpn.switch_vpn_server(idx, pdir=self.pdir, preferred_port=self.preferred_port)
            if ok:
                try:
                    rep = agy_panel.check_ip_deep(timeout=5.0, pdir=self.pdir)
                    self.call_from_thread(self._set_state_fields, ip_rep=rep)
                except Exception:
                    pass
            self.call_from_thread(self._hide_scan_progress)
            self.call_from_thread(self.notify, msg, severity="information" if ok else "error")
        self.call_from_thread(self._refresh_status_worker, False)

    @on(Button.Pressed, "#btn-vpn-bench")
    def _on_vpn_bench(self) -> None:
        if self.scan_busy:
            self.notify("A scan or benchmark is already running.", severity="warning")
            return
        if self._block_if_maintenance("Re-test & connect"):
            return
        self._bench_pool_worker()

    @work(thread=True)
    def _bench_pool_worker(self) -> None:
        if agy_vpn.maintenance_mode():
            self.call_from_thread(self.notify, agy_vpn.MAINTENANCE_MESSAGE_EN, severity="warning")
            return
        self.scan_busy = True
        try:
            vst = agy_vpn.load_vpn_state(self.pdir)
            servers = vst.get("servers") or []
            if not servers:
                self.call_from_thread(self.notify, "No servers in pool.", severity="warning")
                return
            self.call_from_thread(self._show_scan_progress, "Speed-testing saved servers...", 0, len(servers))

            def _prog(done, tot, entry):
                spd = agy_vpn.format_speed(entry.get("speed_kbps"))
                self.call_from_thread(
                    self._show_scan_progress,
                    f"Speed-testing [{done}/{tot}] {entry.get('name', '-')[:26]} ({spd})",
                    done,
                    tot,
                )

            ranked = agy_vpn.benchmark_top_servers(
                servers,
                base_text=self.scanner_cfg["base"] or vst.get("base_text", ""),
                anti_dpi=self.scanner_cfg["anti_dpi"],
                verify_antigravity=True,
                pdir=self.pdir,
                progress_cb=_prog,
            )
            if not ranked:
                self.call_from_thread(self.notify, "No servers passed speed/health check.", severity="error")
                return
            ok, msg, _ = agy_vpn.activate_vpn_pool(
                ranked,
                pdir=self.pdir,
                preferred_port=self.preferred_port,
                base_text=self.scanner_cfg["base"] or vst.get("base_text", ""),
                anti_dpi=self.scanner_cfg["anti_dpi"],
                config_source=vst.get("config_source", ""),
            )
            if ok:
                try:
                    rep = agy_panel.check_ip_deep(timeout=5.0, pdir=self.pdir)
                    self.call_from_thread(self._set_state_fields, ip_rep=rep)
                except Exception:
                    pass
            self.call_from_thread(self.notify, msg, severity="information" if ok else "error")
        finally:
            self.scan_busy = False
            self.call_from_thread(self._hide_scan_progress)
            self.call_from_thread(self._refresh_status_worker, False)

    @on(Button.Pressed, "#btn-vpn-clear")
    def _on_vpn_clear(self) -> None:
        def _after_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            active_cfg, _, _ = agy_panel._resolve_configs_file(self.pdir)
            ok, msg = agy_vpn.clear_saved_vpn_pool(pdir=self.pdir, preferred_port=self.preferred_port)
            agy_panel._clear_healthy_files(active_cfg, self.pdir)
            self.ip_rep = None
            self.notify(msg, severity="information" if ok else "warning")
            self._refresh_status_worker(check_update=False)

        self.push_screen(
            ConfirmModal(
                "Clear Saved Servers?",
                "This stops Built-in VPN (if active) and removes the saved server pool.",
                confirm_label="Clear Pool",
                confirm_variant="error",
            ),
            _after_confirm,
        )

    def _scan_configs_file_action(self) -> None:
        if self.scan_busy:
            self.notify("Scan already running.", severity="warning")
            return
        active_cfg, cfg_count, _ = agy_panel._resolve_configs_file(self.pdir)
        if cfg_count == 0:
            self.notify(f"configs.txt is empty ({active_cfg}). Opening Paste modal instead.", severity="warning")
            self._open_paste_modal()
            return
        with open(active_cfg, encoding="utf-8", errors="replace") as fh:
            raw_text = fh.read()
        self._scan_and_optionally_connect(
            raw_text=raw_text,
            connect_after=not agy_vpn.maintenance_mode(),
            label="configs.txt",
        )

    def _import_configs_file_action(self) -> None:
        if self.scan_busy:
            self.notify("Scan already running. Wait for it to finish first.", severity="warning")
            return

        active_cfg, _, _ = agy_panel._resolve_configs_file(self.pdir)

        def _on_done(res) -> None:
            if not res or not res.get("path"):
                return
            path = res["path"]
            try:
                cur_cfg, _, _ = agy_panel._resolve_configs_file(self.pdir)
                added, msg, target = agy_panel._merge_configs_into_file(path, cur_cfg, self.pdir)
            except Exception as exc:
                agy_checker.log_kit_event(
                    "ERROR", "tui-config-import", str(exc), exc=exc, pdir=self.pdir
                )
                self.notify(f"Import failed: {exc}", severity="error", timeout=5.0)
                return
            self.notify(msg, severity="information" if added else "warning", timeout=5.0)
            if not added:
                return
            try:
                _, raw_text = agy_panel._read_text_file_safely(target)
            except Exception as exc:
                self.notify(f"Imported, but could not read configs.txt: {exc}", severity="warning")
                return
            self.notify(
                f"configs.txt updated at {target}. Testing imported configs now...",
                timeout=4.0,
            )
            self._scan_and_optionally_connect(
                raw_text=raw_text,
                connect_after=not agy_vpn.maintenance_mode(),
                label="imported configs.txt",
            )

        self.push_screen(ImportConfigsModal(target_path=active_cfg), _on_done)

    def _open_configs_file_action(self) -> None:
        try:
            active_cfg, count, _ = agy_panel._resolve_configs_file(self.pdir)
            agy_checker.ensure_configs_file(active_cfg)
            if hasattr(os, "startfile"):
                os.startfile(active_cfg)  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(
                    ["open", active_cfg],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                subprocess.Popen(
                    ["xdg-open", active_cfg],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            self.notify(
                f"Opened {active_cfg} ({count} config(s)). Paste/save there, then click Test configs.txt.",
                timeout=5.0,
            )
        except Exception as exc:
            active_cfg = locals().get("active_cfg") or os.path.join(self.pdir, "configs.txt")
            self.notify(
                f"Could not open the editor automatically. Put your configs in: {active_cfg} ({exc})",
                severity="warning",
                timeout=6.0,
            )

    @on(Button.Pressed, "#btn-scan-file")
    def _on_scan_file(self) -> None:
        self._scan_configs_file_action()

    @on(Button.Pressed, "#btn-scan-paste")
    def _on_scan_paste(self) -> None:
        self._open_paste_modal()

    def _open_paste_modal(self) -> None:
        if self.scan_busy:
            self.notify("Scan already running.", severity="warning")
            return
        active_cfg, cfg_count, _ = agy_panel._resolve_configs_file(self.pdir)

        def _on_done(res) -> None:
            if not res:
                return
            act = res.get("action")
            if act == "use_file":
                self._scan_configs_file_action()
                return
            if act == "import_file":
                self._import_configs_file_action()
                return
            if act == "open_file":
                self._open_configs_file_action()
                return
            self._scan_and_optionally_connect(
                entered=res["text"],
                connect_after=res["connect"],
                label="pasted configs",
            )

        self.push_screen(PasteConfigsModal(configs_path=active_cfg, configs_count=cfg_count), _on_done)

    @on(Button.Pressed, "#btn-scan-free")
    def _on_scan_free(self) -> None:
        if self.scan_busy:
            self.notify("Scan already running.", severity="warning")
            return
        if not self._free_repo_notified and _consume_free_repo_notice(self.pdir):
            self._free_repo_notified = True
            self.notify(
                f"This project uses {FREE_CONFIG_REPO_URL} for free configs — if you'd like, go support their repo!",
                title="Free Configs Source",
                severity="information",
                timeout=8.0,
            )
        self._scan_and_optionally_connect(
            free_source=self.scanner_cfg["source"],
            free_limit=self.scanner_cfg["free_limit"],
            connect_after=True,
            label=f"free list ({self.scanner_cfg['source']})",
        )

    @on(Button.Pressed, "#btn-scan-settings")
    def _on_scan_settings(self) -> None:
        def _on_done(res) -> None:
            if not res:
                return
            act = res.get("action")
            if act == "save":
                self.scanner_cfg["anti_dpi"] = res["anti_dpi"]
                self.scanner_cfg["base"] = res["base"]
                self.scanner_cfg["source"] = res.get("source", self.scanner_cfg["source"])
                self.scanner_cfg["free_limit"] = res["free_limit"]
                self.query_one("#switch-dpi", Switch).value = res["anti_dpi"]
                self.notify("Scanner settings saved.", severity="information")
            elif act == "install_xray":
                self._install_xray_worker()
            elif act == "browser_login":
                self._browser_login_worker()
            elif act == "browser_logout":
                agy_browser_region.browser_logout(pdir=self.pdir)
                self.notify("Cleared Google browser session.", severity="information")

        self.push_screen(ScannerSettingsModal(self.scanner_cfg, self.pdir), _on_done)

    @work(thread=True)
    def _run_autofix_worker(self) -> None:
        if agy_vpn.maintenance_mode():
            self.call_from_thread(self.notify, agy_vpn.MAINTENANCE_MESSAGE_EN, severity="warning")
            return
        active_cfg, cfg_count, _ = agy_panel._resolve_configs_file(self.pdir)
        _, healthy_count = agy_panel._resolve_healthy_file(self.pdir)
        if cfg_count > 0:
            with open(active_cfg, encoding="utf-8", errors="replace") as fh:
                self._run_scan_pipeline(raw_text=fh.read(), connect_after=True, label="configs.txt")
        elif healthy_count > 0:
            h_path, _ = agy_panel._resolve_healthy_file(self.pdir)
            with open(h_path, encoding="utf-8", errors="replace") as fh:
                self._run_scan_pipeline(raw_text=fh.read(), connect_after=True, label="healthy_configs.txt")
        else:
            self._run_scan_pipeline(
                free_source=self.scanner_cfg["source"],
                free_limit=self.scanner_cfg["free_limit"],
                connect_after=True,
                label=f"free list ({self.scanner_cfg['source']})",
            )

    @work(thread=True)
    def _scan_and_optionally_connect(
        self,
        *,
        raw_text=None,
        entered=None,
        free_source=None,
        free_limit=40,
        connect_after=True,
        label="configs",
    ) -> None:
        self._run_scan_pipeline(
            raw_text=raw_text,
            entered=entered,
            free_source=free_source,
            free_limit=free_limit,
            connect_after=connect_after,
            label=label,
        )

    def _run_scan_pipeline(
        self,
        *,
        raw_text=None,
        entered=None,
        free_source=None,
        free_limit=40,
        connect_after=True,
        label="configs",
    ) -> None:
        if self.scan_busy:
            return
        self.scan_busy = True
        connect_requested = bool(connect_after)
        if agy_vpn.maintenance_mode():
            connect_after = False
        up = (os.environ.get("AGY_UPSTREAM_PROXY") or "").strip() or None
        base_text = self.scanner_cfg.get("base", "")
        anti_dpi = bool(self.scanner_cfg.get("anti_dpi"))
        try:
            if not agy_checker.find_xray_binary(self.pdir):
                self.call_from_thread(self._show_scan_progress, "Installing Xray-core...", 10, 100)
                try:
                    agy_checker.install_xray(pdir=self.pdir, proxy_url=up)
                except Exception as exc:
                    self.call_from_thread(self.notify, f"Xray install failed: {exc}", severity="error")
                    return

            if raw_text is None and entered is not None:
                self.call_from_thread(self._show_scan_progress, "Loading pasted/subscription configs...", 15, 100)
                raw_text = agy_checker.load_input_text(entered, proxy_url=up, base_text=base_text)
            elif raw_text is None and free_source:
                self.call_from_thread(self._show_scan_progress, f"Downloading {label}...", 15, 100)
                raw_text = agy_checker.load_input_text("", source=free_source, proxy_url=up, base_text=base_text)

            if not raw_text or not agy_checker.extract_links(raw_text, allow_bare_ips=bool(base_text.strip())):
                self.call_from_thread(self.notify, "No valid V2Ray or proxy links found.", severity="warning")
                return

            shuffle = bool(free_source and free_source != "top100")
            limit = int(free_limit) if free_source else 0
            br_signed = (not connect_after) and agy_browser_region.has_browser_session(self.pdir)
            mode = "browser" if br_signed else "fast"
            need = "all" if br_signed else "antigravity"

            def _on_prog(done, tot, r):
                ms_s = f"{r.ms}ms" if r.ms > 0 else "-"
                self.call_from_thread(
                    self._show_scan_progress,
                    f"Scanning [{done}/{tot}] {r.name[:24]} ({r.status}, {ms_s})",
                    done,
                    tot,
                )

            def _do_scan(scan_mode, scan_need):
                return agy_checker.scan_configs(
                    raw_text,
                    base_text=base_text,
                    need=scan_need,
                    mode=scan_mode,
                    anti_dpi=agy_checker.AntiDpiProfile(enabled=anti_dpi),
                    limit=limit,
                    shuffle=shuffle,
                    pdir=self.pdir,
                    progress_cb=_on_prog,
                )

            try:
                results = _do_scan(mode, need)
            except Exception as exc:
                if mode == "browser" and agy_panel._is_browser_session_error(exc):
                    self.call_from_thread(
                        self.notify,
                        "Google browser session expired — using Fast Mode (API + GeoIP).",
                        severity="warning",
                        timeout=3.5,
                    )
                    results = _do_scan("fast", "antigravity")
                else:
                    raise

            healthy = [r for r in results if r.status in ("ok", "reachable")]
            if healthy:
                self.call_from_thread(self._show_scan_progress, "Speed-testing top healthy servers...", 0, 5)

                def _on_spd(done, tot, r, _err):
                    spd = agy_vpn.format_speed(getattr(r, "speed_kbps", 0.0))
                    self.call_from_thread(
                        self._show_scan_progress,
                        f"Speed-test [{done}/{tot}] {r.name[:24]} ({spd})",
                        done,
                        tot,
                    )

                results = agy_vpn.apply_speed_test_to_results(
                    results,
                    top_n=agy_vpn.DEFAULT_TOP_SPEED_COUNT,
                    base_text=base_text,
                    anti_dpi=anti_dpi,
                    pdir=self.pdir,
                    progress_cb=_on_spd,
                )
                healthy = [r for r in results if r.status in ("ok", "reachable")]

            source_kind = "free" if free_source else "custom"
            self.call_from_thread(
                self._set_state_fields,
                last_scan_results=results,
                last_scan_source=source_kind,
            )
            active_cfg, _, _ = agy_panel._resolve_configs_file(self.pdir)
            agy_panel._save_healthy_configs(results, active_cfg, self.pdir)

            if not healthy:
                self.call_from_thread(self._set_state_fields, vpn_table_mode="scan")
                self.call_from_thread(
                    self.notify,
                    f"Scan complete ({len(results)} tested) — 0 healthy servers found.",
                    severity="warning",
                    timeout=4.0,
                )
                return

            if connect_after:
                self.call_from_thread(self._show_scan_progress, "Connecting to best server (#1 of Top 5)...", 90, 100)
                ranked = [agy_vpn.result_to_server_entry(r) for r in healthy[: agy_vpn.DEFAULT_TOP_SPEED_COUNT]]
                ok_act, msg_act, _ = agy_vpn.activate_vpn_pool(
                    ranked,
                    pdir=self.pdir,
                    preferred_port=self.preferred_port,
                    base_text=base_text,
                    anti_dpi=anti_dpi,
                    config_source=source_kind,
                )
                if ok_act:
                    try:
                        rep = agy_panel.check_ip_deep(timeout=5.0, pdir=self.pdir)
                        self.call_from_thread(self._set_state_fields, ip_rep=rep)
                    except Exception:
                        pass
                self.call_from_thread(self._set_state_fields, vpn_table_mode="pool")
                self.call_from_thread(
                    self.notify,
                    msg_act,
                    severity="information" if ok_act else "error",
                    timeout=4.0,
                )
            else:
                self.call_from_thread(self._set_state_fields, vpn_table_mode="scan")
                note = (
                    f" Scan/test only — Built-in VPN {agy_vpn.MAINTENANCE_LABEL}."
                    if connect_requested and agy_vpn.maintenance_mode()
                    else ""
                )
                self.call_from_thread(
                    self.notify,
                    f"Scan complete: {len(healthy)} healthy server(s) found.{note}",
                    severity="information",
                    timeout=5.0,
                )
        except Exception as exc:
            agy_checker.log_kit_event("ERROR", "tui-scan", str(exc), exc=exc, pdir=self.pdir)
            self.call_from_thread(self.notify, f"Scan failed: {exc}", severity="error", timeout=5.0)
        finally:
            self.scan_busy = False
            self.call_from_thread(self._hide_scan_progress)
            self.call_from_thread(self._refresh_status_worker, False)

    @on(DataTable.RowSelected, "#vpn-table")
    def _on_vpn_row_selected(self, event: DataTable.RowSelected) -> None:
        key_val = str(event.row_key.value or "")
        if key_val.startswith("pool:"):
            if self._block_if_maintenance("Server switching"):
                return
            idx = int(key_val.split(":", 1)[1])
            self._switch_pool_server_worker(idx)
        elif key_val.startswith("scan:"):
            if self._block_if_maintenance("Connecting to a scan result"):
                return
            idx = int(key_val.split(":", 1)[1])
            if 0 <= idx < len(self.last_scan_results):
                r = self.last_scan_results[idx]
                if r.status not in ("ok", "reachable"):
                    self.notify("That server failed health check. Pick an OK/REACH row.", severity="warning")
                    return
                self._connect_scan_result_worker(r)

    @work(thread=True)
    def _switch_pool_server_worker(self, idx: int) -> None:
        if agy_vpn.maintenance_mode():
            self.call_from_thread(self.notify, agy_vpn.MAINTENANCE_MESSAGE_EN, severity="warning")
            return
        self.call_from_thread(self._show_scan_progress, f"Switching to server #{idx + 1}...", 50, 100)
        ok, msg, _ = agy_vpn.switch_vpn_server(idx, pdir=self.pdir, preferred_port=self.preferred_port)
        if ok:
            try:
                rep = agy_panel.check_ip_deep(timeout=5.0, pdir=self.pdir)
                self.call_from_thread(self._set_state_fields, ip_rep=rep)
            except Exception:
                pass
        self.call_from_thread(self._hide_scan_progress)
        self.call_from_thread(self.notify, msg, severity="information" if ok else "error")
        self.call_from_thread(self._refresh_status_worker, False)

    @work(thread=True)
    def _connect_scan_result_worker(self, res_obj) -> None:
        if agy_vpn.maintenance_mode():
            self.call_from_thread(self.notify, agy_vpn.MAINTENANCE_MESSAGE_EN, severity="warning")
            return
        self.call_from_thread(self._show_scan_progress, f"Connecting to {res_obj.name}...", 60, 100)
        healthy = [res_obj] + [
            r for r in self.last_scan_results if r is not res_obj and r.status in ("ok", "reachable")
        ]
        ranked = [agy_vpn.result_to_server_entry(r) for r in healthy[: agy_vpn.DEFAULT_MAX_POOL]]
        ok, msg, _ = agy_vpn.activate_vpn_pool(
            ranked,
            pdir=self.pdir,
            preferred_port=self.preferred_port,
            base_text=self.scanner_cfg.get("base", ""),
            anti_dpi=bool(self.scanner_cfg.get("anti_dpi")),
            config_source=self.last_scan_source,
        )
        if ok:
            try:
                rep = agy_panel.check_ip_deep(timeout=5.0, pdir=self.pdir)
                self.call_from_thread(self._set_state_fields, ip_rep=rep)
            except Exception:
                pass
        self.call_from_thread(self._set_state_fields, vpn_table_mode="pool")
        self.call_from_thread(self._hide_scan_progress)
        self.call_from_thread(self.notify, msg, severity="information" if ok else "error")
        self.call_from_thread(self._refresh_status_worker, False)

    # ------------------------------------------------------------------
    # Accounts Actions
    # ------------------------------------------------------------------
    def _selected_account_name(self, table_selector="#acc-table"):
        tbl = self.query_one(table_selector, DataTable)
        if tbl.row_count == 0:
            return None
        try:
            row_key, _ = tbl.coordinate_to_cell_key(tbl.cursor_coordinate)
            return str(row_key.value)
        except Exception:
            return None

    @on(Button.Pressed, "#btn-acc-refresh")
    def _on_acc_refresh(self) -> None:
        self.action_refresh_all()

    @on(Button.Pressed, "#btn-acc-switch")
    def _on_acc_switch(self) -> None:
        name = self._selected_account_name("#acc-table")
        if not name:
            self.notify("Select an account row first.", severity="warning")
            return
        self._switch_account_worker(name)

    @on(DataTable.RowSelected, "#acc-table")
    def _on_acc_row_selected(self, event: DataTable.RowSelected) -> None:
        name = str(event.row_key.value or "")
        if name:
            self._switch_account_worker(name)

    @work(thread=True)
    def _switch_account_worker(self, name: str) -> None:
        st = self.sys_status or agy_panel.collect_system_status(self.preferred_port, self.pdir)
        attach = bool(st["proxy_running"] or st["service_enabled"])
        self.call_from_thread(self.notify, f"Switching to '{name}'...", timeout=2.0)
        try:
            res = agy_accounts.switch_account(name, restart=True, attach_proxy=attach, pdir=self.pdir)
            prof = res["profile"]
            msg = f"Switched to '{prof['name']}' ({prof.get('email') or 'verified'})."
            if res.get("launch_warning"):
                msg += f" ({res['launch_warning']})"
            self.call_from_thread(self.notify, msg, severity="information", timeout=4.0)
        except Exception as exc:
            self.call_from_thread(self.notify, f"Switch failed: {exc}", severity="error", timeout=5.0)
        self.call_from_thread(self._refresh_status_worker, False)

    @on(Button.Pressed, "#btn-acc-add")
    def _on_acc_add(self) -> None:
        st = self.sys_status or agy_panel.collect_system_status(self.preferred_port, self.pdir)
        attach = bool(st["proxy_running"] or st["service_enabled"])

        def _after_wizard(res) -> None:
            if res and res.get("message"):
                self.notify(
                    res["message"],
                    severity="information" if res.get("ok") else "warning",
                    timeout=4.0,
                )
            self._refresh_status_worker(check_update=False)

        self.push_screen(AddAccountModal(self.pdir, attach), _after_wizard)

    @on(Button.Pressed, "#btn-acc-delete")
    def _on_acc_delete(self) -> None:
        name = self._selected_account_name("#acc-table")
        if not name:
            self.notify("Select an account row first.", severity="warning")
            return

        def _after_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            try:
                agy_accounts.delete_account(name, pdir=self.pdir)
                self.notify(f"Deleted profile '{name}'.", severity="information")
            except Exception as exc:
                self.notify(f"Delete failed: {exc}", severity="error")
            self._refresh_status_worker(check_update=False)

        self.push_screen(
            ConfirmModal(
                f"Delete '{name}'?",
                f"Remove saved local profile '{name}'? (Does not sign you out of Google.)",
                confirm_label="Delete",
                confirm_variant="error",
            ),
            _after_confirm,
        )

    # ------------------------------------------------------------------
    # Diagnostics, Xray, Updates & Top-Bar Community
    # ------------------------------------------------------------------
    @on(Button.Pressed, "#btn-diag-ip")
    def _on_diag_ip(self) -> None:
        self.notify("Running deep IP & Antigravity check...", timeout=2.0)
        self._run_ip_check(check_browser=False)

    @on(Button.Pressed, "#btn-diag-browser")
    def _on_diag_browser(self) -> None:
        self.notify("Running deep IP + Google Browser check...", timeout=3.0)
        self._run_ip_check(check_browser=True)

    @on(Button.Pressed, "#btn-diag-xray")
    def _on_diag_xray(self) -> None:
        self._install_xray_worker()

    @work(thread=True)
    def _install_xray_worker(self) -> None:
        up = (os.environ.get("AGY_UPSTREAM_PROXY") or "").strip() or None
        self.call_from_thread(self.notify, "Downloading Xray-core from GitHub...", timeout=3.0)
        try:
            path = agy_checker.install_xray(pdir=self.pdir, proxy_url=up)
            self.call_from_thread(self.notify, f"Xray-core installed: {path}", severity="information")
        except Exception as exc:
            self.call_from_thread(self.notify, f"Xray install failed: {exc}", severity="error")
        self.call_from_thread(self._refresh_status_worker, False)

    @work(thread=True)
    def _browser_login_worker(self) -> None:
        self.call_from_thread(self.notify, "Opening isolated Chromium for Google sign-in...", timeout=3.0)
        try:
            agy_browser_region.browser_login(pdir=self.pdir)
            self.call_from_thread(self.notify, "Google browser session saved.", severity="information")
        except Exception as exc:
            self.call_from_thread(self.notify, f"Browser sign-in failed: {exc}", severity="error")
        self.call_from_thread(self._refresh_status_worker, False)

    @on(Button.Pressed, "#btn-diag-update")
    @on(Button.Pressed, "#update-pill")
    def _on_check_update(self) -> None:
        self._check_and_prompt_update()

    @work(thread=True)
    def _check_and_prompt_update(self) -> None:
        up = agy_panel._resolve_update_proxy(self.pdir)
        self.call_from_thread(self.notify, "Checking GitHub for updates...", timeout=2.0)
        try:
            info = agy_version.check_for_updates(pdir=self.pdir, proxy_url=up, timeout=5.0, force=True)
            self.call_from_thread(self._set_state_fields, update_info=info)
        except Exception as exc:
            self.call_from_thread(self.notify, f"Update check failed: {exc}", severity="error")
            return

        if info.get("status") == "error":
            self.call_from_thread(self.notify, f"Update check failed: {info.get('error')}", severity="error")
            return

        if info.get("update_available"):
            latest = info.get("latest") or "?"
            title = f"Update to v{latest}?"
            body = f"New version v{latest} is available (current: v{agy_version.VERSION}). Download and apply now?"
            tag = latest
        else:
            title = "Already Up To Date"
            body = f"AgyConnect is on the latest version (v{agy_version.VERSION}). Re-sync latest files from GitHub anyway?"
            tag = info.get("latest") or ""

        self.call_from_thread(self._prompt_update_modal, title, body, tag)

    def _prompt_update_modal(self, title: str, body: str, tag: str) -> None:
        def _after_confirm(confirmed: bool) -> None:
            if confirmed:
                self._apply_update_worker(tag)

        self.push_screen(
            ConfirmModal(title, body, confirm_label="Download & Update", confirm_variant="success"),
            _after_confirm,
        )

    def _schedule_restart_after_update(self, note: str) -> None:
        self.notify(note, severity="information", timeout=4.0)
        self.set_timer(0.8, lambda: self.exit(_RESTART_SENTINEL))

    @work(thread=True)
    def _apply_update_worker(self, tag: str) -> None:
        up = agy_panel._resolve_update_proxy(self.pdir)
        self.call_from_thread(self.notify, "Downloading & applying AgyConnect update...", timeout=4.0)
        try:
            res = agy_version.apply_update(pdir=self.pdir, proxy_url=up, tag=tag)
            if res.get("ok"):
                msg = res.get("message") or "Update complete!"
                self.call_from_thread(
                    self._schedule_restart_after_update,
                    f"{msg} Restarting AgyConnect...",
                )
                return
            self.call_from_thread(
                self.notify,
                res.get("message") or "Update failed.",
                severity="error",
                timeout=5.0,
            )
        except Exception as exc:
            self.call_from_thread(self.notify, f"Update failed: {exc}", severity="error")
        self.call_from_thread(self._refresh_status_worker, True)

    @on(Button.Pressed, "#btn-top-tg")
    def _on_tg(self) -> None:
        url = agy_panel.TELEGRAM_GROUP_URL
        try:
            webbrowser.open(url)
        except Exception:
            pass
        self.notify(f"Telegram Group: {url}", timeout=4.0)

    @on(Button.Pressed, "#btn-top-gh")
    def _on_gh(self) -> None:
        url = agy_panel._github_repo_url()
        try:
            webbrowser.open(url)
        except Exception:
            pass
        self.notify(f"GitHub Repo: {url}", timeout=4.0)


_RESTART_SENTINEL = "__AGY_RESTART__"


def run_tui(preferred_port=agy_launcher.DEFAULT_PORT, pdir=None, skip_startup=False):
    """Run the Textual Control Center with clean VPN teardown on exit."""
    pdir = pdir or agy_panel._proxy_dir()
    cleaned_up = [False]

    def _disconnect_vpn_on_exit():
        if cleaned_up[0]:
            return
        cleaned_up[0] = True
        try:
            st_v = agy_vpn.load_vpn_state(pdir)
            if st_v.get("enabled"):
                agy_vpn.disable_builtin_vpn(pdir=pdir, preferred_port=preferred_port)
        except Exception:
            pass

    prev_sig_handlers = {}
    if threading.current_thread() is threading.main_thread():
        def _on_term_sig(_signum, _frame):
            _disconnect_vpn_on_exit()
            raise SystemExit(0)

        for sig_name in ("SIGHUP", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    prev_sig_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, _on_term_sig)
                except (ValueError, OSError):
                    pass

    atexit.register(_disconnect_vpn_on_exit)
    result = None
    vpn_was_enabled = False
    try:
        app = AgyConnectTUI(preferred_port=preferred_port, pdir=pdir, skip_startup=skip_startup)
        result = app.run()
        if result == _RESTART_SENTINEL:
            try:
                vpn_was_enabled = bool(agy_vpn.load_vpn_state(pdir).get("enabled"))
            except Exception:
                vpn_was_enabled = False
    finally:
        _disconnect_vpn_on_exit()
        try:
            atexit.unregister(_disconnect_vpn_on_exit)
        except Exception:
            pass
        for sig, prev_h in prev_sig_handlers.items():
            try:
                signal.signal(sig, prev_h)
            except (ValueError, OSError):
                pass
    if result == _RESTART_SENTINEL:
        try:
            agy_panel.disable_proxy_service(preferred_port, pdir=pdir)
        except Exception:
            pass
        agy_panel._reexec_current_process(
            extra_env={"AGY_RESTORE_VPN_ON_RESTART": "1"} if vpn_was_enabled else None
        )
    return 0
