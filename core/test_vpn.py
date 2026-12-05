#!/usr/bin/env python3
"""Tests for Built-in V2Ray VPN, top-5 speed benchmark, auto-failover, and UX flows."""
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

_TEST_HOME = tempfile.mkdtemp(prefix="agy_vpn_home_")
os.environ["HOME"] = _TEST_HOME
os.environ["AGY_HOME"] = _TEST_HOME
os.environ["AGY_PROXY_DIR"] = os.path.join(_TEST_HOME, ".config", "agy-proxy")
# This module tests the legacy VPN flows; maintenance-mode behavior is covered
# separately. Keep the Built-in VPN enabled here.
os.environ["AGY_VPN_MAINTENANCE"] = "0"

import agy_checker  # noqa: E402
import agy_launcher  # noqa: E402
import agy_panel  # noqa: E402
import agy_proxy  # noqa: E402
import agy_vpn  # noqa: E402


def tearDownModule():
    shutil.rmtree(_TEST_HOME, ignore_errors=True)


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_target_http_server(payload_bytes=32768):
    """Local HTTP server serving /speed, /generativelanguage, and /echo."""
    hits = {"count": 0}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits["count"] += 1
            if "generativelanguage" in self.path:
                self.send_response(400)
                self.end_headers()
                return
            if "speed" in self.path:
                self.send_response(200)
                self.send_header("Content-Length", str(payload_bytes))
                self.end_headers()
                self.wfile.write(b"x" * payload_bytes)
                return
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, hits


def _write_vpn_probe_shim(directory):
    """
    Write a launcher that runs `agy_proxy.py` with its Built-in VPN health probes
    pointed at a local test server instead of the real Gemini/Cloud Code APIs.

    The failover test is about proxy plumbing, not Internet reachability, so a
    real 403 from the user's region must not decide the outcome.
    """
    shim = os.path.join(directory, "vpn_probe_shim.py")
    with open(shim, "w", encoding="utf-8") as f:
        f.write(
            "import os, runpy, sys\n"
            f"sys.path.insert(0, {_HERE!r})\n"
            "import agy_checker\n"
            "TARGET = 'http://127.0.0.1:%s/check' % os.environ['AGY_TEST_TARGET_PORT']\n"
            "def _probe(proxy_url=None, timeout=10.0):\n"
            "    try:\n"
            "        code, _, _, _, ms = agy_checker.proxy_http_request(\n"
            "            proxy_url, 'GET', TARGET, timeout=min(timeout, 4.0)\n"
            "        )\n"
            "    except Exception as exc:\n"
            "        return 'error', 0, str(exc)\n"
            "    if code == 200:\n"
            "        return 'ok', ms, ''\n"
            "    return 'error', ms, 'HTTP %s' % code\n"
            "agy_checker.probe_reach = _probe\n"
            "agy_checker.probe_antigravity = lambda proxy_url=None, timeout=10.0: ('ok', '')\n"
            "script = os.environ['AGY_TEST_PROXY_SCRIPT']\n"
            "sys.argv = [script, '--port', os.environ['AGY_TEST_PROXY_PORT'], '--strict-port']\n"
            "runpy.run_path(script, run_name='__main__')\n"
        )
    return shim


def _start_mini_proxy(mode="http", delay_sec=0.0, tag="p"):
    """
    Start a tiny local HTTP-CONNECT or SOCKS5 proxy server that tracks handled connections
    and optionally sleeps `delay_sec` while transferring payload (to simulate a slow server).
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = srv.getsockname()[1]
    stop_ev = threading.Event()
    stats = {"conns": 0, "tag": tag}

    def _pipe(a, b, slow=0.0):
        try:
            first = True
            while True:
                d = a.recv(8192)
                if not d:
                    break
                if slow > 0 and first:
                    time.sleep(slow)
                    first = False
                b.sendall(d)
        except OSError:
            pass
        finally:
            try:
                b.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle(cli):
        up = None
        try:
            if mode == "socks5":
                hdr = cli.recv(2)
                if len(hdr) < 2:
                    return
                cli.recv(hdr[1])
                cli.sendall(b"\x05\x00")
                req = cli.recv(4)
                atyp = req[3]
                if atyp == 1:
                    host = socket.inet_ntoa(cli.recv(4))
                elif atyp == 3:
                    ln = cli.recv(1)[0]
                    host = cli.recv(ln).decode("ascii")
                elif atyp == 4:
                    host = socket.inet_ntop(socket.AF_INET6, cli.recv(16))
                else:
                    return
                tport = int.from_bytes(cli.recv(2), "big")
                up = socket.create_connection((host, tport), timeout=2.0)
                stats["conns"] += 1
                cli.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            else:
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 8192:
                    c = cli.recv(4096)
                    if not c:
                        break
                    buf += c
                if b"\r\n\r\n" not in buf:
                    return
                head, extra = buf.split(b"\r\n\r\n", 1)
                first = head.split(b"\r\n", 1)[0].decode("latin1")
                parts = first.split(" ")
                if len(parts) < 3 or parts[0] != "CONNECT":
                    return
                host, pstr = parts[1].rsplit(":", 1)
                up = socket.create_connection((host.strip("[]"), int(pstr)), timeout=2.0)
                stats["conns"] += 1
                cli.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if extra:
                    up.sendall(extra)

            t1 = threading.Thread(target=_pipe, args=(cli, up, 0.0), daemon=True)
            t2 = threading.Thread(target=_pipe, args=(up, cli, delay_sec), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=3.0)
            t2.join(timeout=3.0)
        except OSError:
            pass
        finally:
            for s in (cli, up):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def _loop():
        srv.settimeout(0.2)
        while not stop_ev.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_handle, args=(c,), daemon=True).start()

    threading.Thread(target=_loop, daemon=True).start()

    def _stop():
        stop_ev.set()
        try:
            srv.close()
        except OSError:
            pass

    return port, stats, _stop


class TestSocks5UpstreamAndBenchmark(unittest.TestCase):
    def test_parse_upstream_socks5_and_forward_via_socks5(self):
        u = agy_proxy.parse_upstream("socks5://user%40x:p%3Ass@127.0.0.1")
        self.assertEqual((u.scheme, u.host, u.port, u.auth), ("socks5", "127.0.0.1", 1080, "user@x:p:ss"))
        u2 = agy_proxy.parse_upstream("socks5h://127.0.0.1:10808")
        self.assertEqual((u2.scheme, u2.host, u2.port), ("socks5h", "127.0.0.1", 10808))

        target_srv, hits = _start_target_http_server()
        socks_port, stats, stop_socks = _start_mini_proxy(mode="socks5")
        try:
            up = agy_proxy.parse_upstream(f"socks5h://127.0.0.1:{socks_port}")
            sock, extra = agy_proxy._open_via_upstream_proxy(up, "127.0.0.1", target_srv.server_port, 3.0)
            self.assertEqual(extra, b"")
            sock.sendall(b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            resp = sock.recv(4096)
            sock.close()
            self.assertIn(b"200 OK", resp)
            self.assertEqual(stats["conns"], 1)
            self.assertGreaterEqual(hits["count"], 1)
        finally:
            stop_socks()
            target_srv.shutdown()
            target_srv.server_close()

    def test_benchmark_top_5_ranks_fastest_first(self):
        target_srv, _ = _start_target_http_server(payload_bytes=65536)
        slow_port, _, stop_slow = _start_mini_proxy(mode="socks5", delay_sec=0.22, tag="slow")
        fast_port, _, stop_fast = _start_mini_proxy(mode="socks5", delay_sec=0.0, tag="fast")
        try:
            speed_url = f"http://127.0.0.1:{target_srv.server_port}/speed"
            candidates = [
                agy_checker.ConfigResult(
                    0, "slow-srv", f"socks5://127.0.0.1:{slow_port}#slow-srv", "socks5", "ok", ms=50, country_code="DE"
                ),
                agy_checker.ConfigResult(
                    1, "fast-srv", f"socks5://127.0.0.1:{fast_port}#fast-srv", "socks5", "ok", ms=80, country_code="NL"
                ),
                agy_checker.ConfigResult(
                    2, "dead-srv", "socks5://127.0.0.1:1#dead-srv", "socks5", "ok", ms=10, country_code="US"
                ),
            ]
            prog = []
            with mock.patch.object(agy_checker, "SPEED_PROBE_URLS", (speed_url,)):
                ranked = agy_vpn.benchmark_top_servers(
                    candidates,
                    top_n=5,
                    timeout=3.0,
                    progress_cb=lambda i, tot, e: prog.append((i, tot, e["name"], e["speed_kbps"])),
                )
            self.assertEqual(len(prog), 3)
            self.assertEqual(ranked[0]["name"], "fast-srv")
            self.assertEqual(ranked[1]["name"], "slow-srv")
            self.assertGreater(ranked[0]["speed_kbps"], ranked[1]["speed_kbps"])

            # apply_speed_test_to_results tests top-5 lowest-ping healthy items, sorts those 5 by speed,
            # and preserves remaining healthy items sorted by ping + failed items at the end.
            scan_res = [
                agy_checker.ConfigResult(0, "slow-ping10", f"socks5://127.0.0.1:{slow_port}#s0", "socks5", "ok", ms=10, country_code="DE"),
                agy_checker.ConfigResult(1, "fast-ping80", f"socks5://127.0.0.1:{fast_port}#f1", "socks5", "ok", ms=80, country_code="NL"),
                agy_checker.ConfigResult(2, "slow-ping20", f"socks5://127.0.0.1:{slow_port}#s2", "socks5", "ok", ms=20, country_code="FR"),
                agy_checker.ConfigResult(3, "slow-ping30", f"socks5://127.0.0.1:{slow_port}#s3", "socks5", "ok", ms=30, country_code="FI"),
                agy_checker.ConfigResult(4, "slow-ping40", f"socks5://127.0.0.1:{slow_port}#s4", "socks5", "ok", ms=40, country_code="US"),
                agy_checker.ConfigResult(5, "extra-ping200", f"socks5://127.0.0.1:{fast_port}#e5", "socks5", "ok", ms=200, country_code="CA"),
                agy_checker.ConfigResult(6, "bad-srv", "socks5://127.0.0.1:1#bad", "socks5", "error", ms=0, err="timeout"),
            ]
            with mock.patch.object(agy_checker, "SPEED_PROBE_URLS", (speed_url,)):
                ordered = agy_vpn.apply_speed_test_to_results(scan_res, top_n=5, timeout=3.0)
            self.assertEqual(ordered[0].name, "fast-ping80")
            self.assertGreater(ordered[0].speed_kbps, ordered[1].speed_kbps)
            self.assertEqual(ordered[5].name, "extra-ping200")
            self.assertEqual(ordered[5].speed_kbps, 0.0)
            self.assertEqual(ordered[5].ms, 200)
            self.assertEqual(ordered[6].name, "bad-srv")
        finally:
            stop_slow()
            stop_fast()
            target_srv.shutdown()
            target_srv.server_close()


class TestManagedTunnelAndLiveFailover(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="agy_vpn_test_")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_managed_tunnel_runs_xray_with_clean_env_and_cleans_up(self):
        if sys.platform == "win32":
            self.skipTest("POSIX mock xray script test")
        bin_dir = os.path.join(self.tmpdir, "bin")
        os.makedirs(bin_dir, exist_ok=True)
        fake_xray = os.path.join(bin_dir, "xray")
        env_dump = os.path.join(self.tmpdir, "xray_env.json")
        with open(fake_xray, "w", encoding="utf-8") as f:
            f.write(
                f"#!{sys.executable}\n"
                "import json, os, signal, socket, sys, time\n"
                "cfg_path = sys.argv[sys.argv.index('-c') + 1]\n"
                "with open(cfg_path) as fh:\n"
                "    cfg = json.load(fh)\n"
                f"with open({env_dump!r}, 'w') as ef:\n"
                "    json.dump({'HTTP_PROXY': os.environ.get('HTTP_PROXY'), 'port': cfg['inbounds'][0]['port']}, ef)\n"
                "port = cfg['inbounds'][0]['port']\n"
                "srv = socket.socket()\n"
                "srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                "srv.bind(('127.0.0.1', port))\n"
                "srv.listen(4)\n"
                "srv.settimeout(0.2)\n"
                "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
                "while True:\n"
                "    try:\n"
                "        c, _ = srv.accept()\n"
                "        c.close()\n"
                "    except socket.timeout:\n"
                "        pass\n"
            )
        os.chmod(fake_xray, 0o755)

        link = "vless://00000000-0000-4000-8000-000000000001@203.0.113.10:443?security=tls&sni=a.example&type=ws#v1"
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:8899", "AGY_PROXY_DIR": self.tmpdir}):
            tun = agy_vpn.ManagedTunnel(link, pdir=self.tmpdir)
            tun.start()
            try:
                self.assertTrue(tun.is_alive())
                self.assertTrue(tun.proxy_url.startswith("http://127.0.0.1:"))
                self.assertTrue(os.path.isfile(os.path.join(self.tmpdir, "vpn_xray.pid")))
                with open(env_dump, encoding="utf-8") as ef:
                    dumped = json.load(ef)
                self.assertIsNone(dumped["HTTP_PROXY"])
                self.assertEqual(dumped["port"], tun.port)
            finally:
                tun.stop()
        self.assertFalse(tun.is_alive())
        self.assertFalse(os.path.isfile(os.path.join(self.tmpdir, "vpn_xray.pid")))

    def test_live_proxy_supervisor_auto_failover_and_reload(self):
        target_srv, _ = _start_target_http_server()
        p1, stats1, stop_p1 = _start_mini_proxy(mode="socks5", tag="srv1")
        p2, stats2, stop_p2 = _start_mini_proxy(mode="http", tag="srv2")

        agy_vpn.save_vpn_state(
            {
                "enabled": True,
                "active_index": 0,
                "servers": [
                    {"link": f"socks5://127.0.0.1:{p1}#srv1", "name": "srv1", "country_code": "DE", "speed_kbps": 9000.0, "ping_ms": 90},
                    {"link": f"http://127.0.0.1:{p2}#srv2", "name": "srv2", "country_code": "NL", "speed_kbps": 5000.0, "ping_ms": 120},
                ],
            },
            pdir=self.tmpdir,
        )

        proxy_port = _free_port()
        proxy_script = os.path.join(_HERE, "agy_proxy.py")
        probe_shim = _write_vpn_probe_shim(self.tmpdir)
        env = os.environ.copy()
        env["AGY_PROXY_DIR"] = self.tmpdir
        env["AGY_TEST_TARGET_PORT"] = str(target_srv.server_port)
        env["AGY_TEST_PROXY_SCRIPT"] = proxy_script
        env["AGY_TEST_PROXY_PORT"] = str(proxy_port)
        env.pop("AGY_UPSTREAM_PROXY", None)
        proc = subprocess.Popen(
            [sys.executable, probe_shim],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not agy_launcher.is_proxy_healthy(proxy_port):
                if proc.poll() is not None:
                    out = proc.stdout.read().decode("utf-8", "replace")
                    self.fail(f"agy_proxy exited early: {out}")
                time.sleep(0.1)
            self.assertTrue(agy_launcher.is_proxy_healthy(proxy_port))

            # Verify initial status and traffic goes through srv1
            st0 = agy_vpn.send_proxy_control(proxy_port, "/_agy_vpn_status", pdir=self.tmpdir)
            self.assertEqual(st0["status"], "connected")
            self.assertEqual(st0["active_name"], "srv1")

            code, _, _, body, _ = agy_checker.proxy_http_request(
                f"http://127.0.0.1:{proxy_port}",
                "GET",
                f"http://127.0.0.1:{target_srv.server_port}/check",
                timeout=4.0,
            )
            self.assertEqual(code, 200)
            self.assertEqual(body, b"ok")
            self.assertGreaterEqual(stats1["conns"], 1)

            # Kill srv1 to trigger reactive failure -> automatic failover to srv2
            stop_p1()
            try:
                agy_checker.proxy_http_request(
                    f"http://127.0.0.1:{proxy_port}",
                    "GET",
                    f"http://127.0.0.1:{target_srv.server_port}/fail1",
                    timeout=4.0,
                )
            except Exception:
                pass

            # Wait briefly for supervisor to switch to srv2
            sw_deadline = time.monotonic() + 6.0
            switched = False
            while time.monotonic() < sw_deadline:
                st1 = agy_vpn.send_proxy_control(proxy_port, "/_agy_vpn_status", pdir=self.tmpdir)
                if st1 and st1.get("active_name") == "srv2" and st1.get("status") == "connected":
                    switched = True
                    break
                time.sleep(0.15)
            self.assertTrue(switched, f"Did not fail over to srv2; status={st1}")

            # New traffic now succeeds transparently through srv2 on the same proxy port!
            code2, _, _, body2, _ = agy_checker.proxy_http_request(
                f"http://127.0.0.1:{proxy_port}",
                "GET",
                f"http://127.0.0.1:{target_srv.server_port}/after",
                timeout=4.0,
            )
            self.assertEqual(code2, 200)
            self.assertEqual(body2, b"ok")
            self.assertGreaterEqual(stats2["conns"], 1)

            # Disable Built-in VPN live without stopping proxy port
            ok_off, _ = agy_vpn.disable_builtin_vpn(pdir=self.tmpdir, preferred_port=proxy_port)
            self.assertTrue(ok_off)
            st2 = agy_vpn.send_proxy_control(proxy_port, "/_agy_vpn_status", pdir=self.tmpdir)
            self.assertEqual(st2["status"], "off")
            self.assertTrue(agy_launcher.is_proxy_healthy(proxy_port))
        finally:
            stop_p1()
            stop_p2()
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except Exception:
                proc.kill()
                proc.wait(timeout=1.0)
            if proc.stdout is not None:
                proc.stdout.close()
            target_srv.shutdown()
            target_srv.server_close()


class TestPanelUXAndCLIFlows(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="agy_vpn_ux_")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_startup_bad_ip_triggers_autofix_scan_and_connect(self):
        bad_ip = {
            "ok": False,
            "geo": {"ip": "5.1.2.3", "country_code": "IR"},
            "antigravity_status": "blocked",
            "antigravity_error": "cloudcode-pa: HTTP 403",
            "warnings": ["Exit IP country (IR) is restricted"],
        }
        good_ip = {
            "ok": True,
            "geo": {"ip": "185.1.2.3", "country_code": "DE"},
            "antigravity_status": "ok",
            "google_ms": 110,
            "warnings": [],
        }
        cfg_file = os.path.join(self.tmpdir, "configs.txt")
        with open(cfg_file, "w", encoding="utf-8") as f:
            f.write("socks5://127.0.0.1:1080#s1\n")

        fake_res = [
            agy_checker.ConfigResult(0, "DE-1", "socks5://127.0.0.1:1080#DE-1", "socks5", "ok", ms=110, country_code="DE"),
        ]
        ranked = [
            {"link": "socks5://127.0.0.1:1080#DE-1", "name": "DE-1", "protocol": "socks5", "country_code": "DE", "ping_ms": 110, "speed_kbps": 12000.0, "status": "ok"}
        ]
        fake_st = {
            "proxy_running": True,
            "proxy_port": 8899,
            "service_enabled": False,
            "service_installed": False,
            "service_kind": "launchd",
            "ca_ready": True,
            "upstream_ok": True,
            "upstream_summary": "Built-in VPN [connected]: DE-1 (DE)",
            "vpn_state": {"enabled": True, "active_index": 0, "servers": ranked},
            "vpn_runtime": {"enabled": True, "status": "connected", "active_name": "DE-1", "active_cc": "DE", "active_speed_kbps": 12000.0, "active_ping_ms": 110},
            "app_running": False,
            "app_attached": False,
            "active_account": {"signed_in": False, "email": "", "fingerprint": "", "profile_name": ""},
            "saved_accounts": [],
        }

        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": ""}, clear=False), \
             mock.patch.object(agy_panel, "startup_with_checklist", return_value=(True, "ok", bad_ip)), \
             mock.patch.object(agy_panel, "_resolve_configs_file", return_value=(cfg_file, 1, [cfg_file])), \
             mock.patch.object(agy_checker, "find_xray_binary", return_value="/usr/bin/xray"), \
             mock.patch.object(agy_checker, "scan_configs", return_value=fake_res) as m_scan, \
             mock.patch.object(agy_vpn, "apply_speed_test_to_results", side_effect=lambda res, **kw: [setattr(r, "speed_kbps", 12000.0) or r for r in res]) as m_bench, \
             mock.patch.object(agy_vpn, "activate_vpn_pool", return_value=(True, "Built-in VPN active", fake_st["vpn_runtime"])) as m_act, \
             mock.patch.object(agy_panel, "check_ip_deep", return_value=good_ip), \
             mock.patch.object(agy_panel, "collect_system_status", return_value=fake_st), \
             mock.patch("agy_version.check_for_updates", return_value=None), \
             mock.patch.object(agy_panel, "_prompt", side_effect=["1", "", "0"]):
            rc = agy_panel.run_interactive_panel(pdir=self.tmpdir)

        self.assertEqual(rc, 0)
        m_scan.assert_called_once()
        m_bench.assert_called_once()
        m_act.assert_called_once()

    def test_builtin_vpn_menu_switch_failover_off_and_launcher_check(self):
        servers = [
            {"link": "socks5://127.0.0.1:1080#s1", "name": "DE-1", "protocol": "socks5", "country_code": "DE", "ping_ms": 100, "speed_kbps": 10000.0},
            {"link": "socks5://127.0.0.1:1081#s2", "name": "NL-2", "protocol": "socks5", "country_code": "NL", "ping_ms": 120, "speed_kbps": 8000.0},
        ]
        agy_vpn.save_vpn_state({"enabled": True, "active_index": 0, "servers": servers}, pdir=self.tmpdir)
        agy_vpn.save_vpn_runtime({"enabled": True, "status": "connected", "proxy_url": "http://127.0.0.1:10818", "active_name": "DE-1"}, pdir=self.tmpdir)

        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": "", "HTTPS_PROXY": "", "https_proxy": ""}, clear=False):
            chk = agy_launcher.check_upstream_proxy(8899, proxy_dir=self.tmpdir)
            self.assertTrue(chk.ok)
            self.assertIn("Built-in VPN", chk.summary)
            self.assertIn("DE-1", chk.summary)

        # CLI vpn status, next, off
        with mock.patch.object(agy_vpn, "failover_next_server", return_value=(True, "switched", {})) as m_next, \
             mock.patch.object(agy_vpn, "disable_builtin_vpn", return_value=(True, "turned off")) as m_off:
            with mock.patch.dict(os.environ, {"AGY_PROXY_DIR": self.tmpdir}):
                self.assertEqual(agy_panel.main(["vpn", "status"]), 0)
                self.assertEqual(agy_panel.main(["vpn", "next"]), 0)
                self.assertEqual(agy_panel.main(["vpn", "off"]), 0)
            m_next.assert_called_once()
            m_off.assert_called_once()

        # CLI scan --connect
        cfg_file = os.path.join(self.tmpdir, "in.txt")
        with open(cfg_file, "w", encoding="utf-8") as f:
            f.write("socks5://127.0.0.1:1080#DE-1\n")
        fake_res = [agy_checker.ConfigResult(0, "DE-1", "socks5://127.0.0.1:1080#DE-1", "socks5", "ok", ms=90, country_code="DE")]
        with mock.patch.dict(os.environ, {"AGY_PROXY_DIR": self.tmpdir}), \
             mock.patch.object(agy_checker, "scan_configs", return_value=fake_res), \
             mock.patch.object(agy_vpn, "apply_speed_test_to_results", side_effect=lambda res, **kw: [setattr(r, "speed_kbps", 10000.0) or r for r in res]) as m_bench, \
             mock.patch.object(agy_vpn, "activate_vpn_pool", return_value=(True, "active", {})) as m_act, \
             mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.1.1.1", "country_code": "DE"}}):
            self.assertEqual(agy_panel.main(["scan", cfg_file, "--connect", "--top", "5"]), 0)
        m_bench.assert_called_once()
        m_act.assert_called_once()

        # Unified menu [4]: switch server ([w], [2]) -> settings toggle anti-dpi ([s],[1],[0]) -> free list scan & connect ([3], Enter, Enter) -> off ([x]) -> back ([0])
        # Also verify option [4] Speed-Test healthy_configs.txt was removed from scanner menu.
        test_port = _free_port()
        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": "", "HTTPS_PROXY": "", "https_proxy": "", "AGY_PROXY_DIR": self.tmpdir}, clear=False), \
             mock.patch.object(agy_panel, "_service_status", return_value=("LaunchAgent", False, False)), \
             mock.patch.object(agy_checker, "find_xray_binary", return_value="/usr/bin/xray"), \
             mock.patch.object(agy_checker, "load_input_text", return_value="socks5://127.0.0.1:1080#FREE-DE\n") as m_load_free, \
             mock.patch.object(agy_checker, "scan_configs", return_value=fake_res), \
             mock.patch.object(agy_vpn, "apply_speed_test_to_results", side_effect=lambda res, **kw: [setattr(r, "speed_kbps", 10000.0) or r for r in res]) as m_free_bench, \
             mock.patch.object(agy_vpn, "activate_vpn_pool", return_value=(True, "active", {})) as m_free_act, \
             mock.patch.object(agy_vpn, "sync_proxy_daemon", return_value=(True, "synced", {})) as m_sync, \
             mock.patch.object(agy_vpn, "switch_vpn_server", return_value=(True, "switched to NL-2", {})) as m_sw, \
             mock.patch.object(agy_vpn, "disable_builtin_vpn", return_value=(True, "off")) as m_dis, \
             mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.1.1.1", "country_code": "NL"}}), \
             mock.patch.object(agy_panel, "_prompt", side_effect=["w", "2", "s", "1", "0", "3", "", "", "x", "0"]):
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                agy_panel.config_scanner_menu(preferred_port=test_port, pdir=self.tmpdir)
        out_txt = buf.getvalue()
        self.assertNotIn("Speed-Test top 5 & Connect healthy_configs.txt", out_txt)
        m_load_free.assert_called_once()
        m_free_bench.assert_called_once()
        m_free_act.assert_called_once()
        m_sync.assert_called_once()
        m_sw.assert_called_once()
        m_dis.assert_called_once()
        self.assertTrue(agy_vpn.load_vpn_state(self.tmpdir)["anti_dpi"])

    def test_supervisor_failover_on_403_blocked(self):
        p1, _, stop_p1 = _start_mini_proxy(mode="http", tag="blk")
        p2, _, stop_p2 = _start_mini_proxy(mode="http", tag="clean")
        try:
            agy_vpn.save_vpn_state(
                {
                    "enabled": True,
                    "active_index": 0,
                    "servers": [
                        {"link": f"http://127.0.0.1:{p1}#blk", "name": "blk", "country_code": "RU"},
                        {"link": f"http://127.0.0.1:{p2}#clean", "name": "clean", "country_code": "DE"},
                    ],
                },
                pdir=self.tmpdir,
            )
            upstream_urls = []

            def _fake_probe(proxy_url, check_antigravity=False):
                if f":{p1}" in proxy_url:
                    return "blocked", 80, "cloudcode-pa: HTTP 403"
                return "ok", 95, ""

            sup = agy_vpn.VpnSupervisor(
                pdir=self.tmpdir,
                listen_port=8899,
                set_upstream_cb=lambda u: upstream_urls.append(u),
                watchdog_interval=60.0,
                probe_fn=_fake_probe,
            )
            sup.start(initial_wait=2.0)
            try:
                self.assertEqual(sup.status()["active_name"], "blk")
                sup.note_blocked("cloudcode-pa: HTTP 403")
                deadline = time.monotonic() + 4.0
                while time.monotonic() < deadline and sup.status()["active_name"] != "clean":
                    time.sleep(0.05)
                st = sup.status()
                self.assertEqual(st["active_name"], "clean")
                self.assertEqual(st["status"], "connected")
                self.assertEqual(st["switch_count"], 1)
                self.assertIn("403", st["last_switch_reason"])
            finally:
                sup.stop()
        finally:
            stop_p1()
            stop_p2()

    def test_quick_verify_saved_pool_removes_dead_without_speed_test(self):
        p_ok, _, stop_ok = _start_mini_proxy(mode="http", tag="alive")
        dead_port = _free_port()
        try:
            agy_vpn.save_vpn_state(
                {
                    "enabled": False,
                    "active_index": 0,
                    "servers": [
                        {"link": f"http://127.0.0.1:{dead_port}#dead", "name": "dead", "country_code": "US", "ping_ms": 100, "speed_kbps": 1500.0},
                        {"link": f"http://127.0.0.1:{p_ok}#alive", "name": "alive", "country_code": "DE", "ping_ms": 200, "speed_kbps": 2500.0},
                    ],
                },
                pdir=self.tmpdir,
            )

            def _fake_reach(proxy_url, timeout=5.0):
                if f":{p_ok}" in (proxy_url or ""):
                    return "ok", 75, ""
                return "error", 0, "unreachable"

            def _fake_agy(proxy_url, timeout=5.0):
                if f":{p_ok}" in (proxy_url or ""):
                    return "ok", ""
                return "blocked", "HTTP 403"

            with mock.patch.object(agy_checker, "probe_reach", side_effect=_fake_reach), \
                 mock.patch.object(agy_checker, "probe_antigravity", side_effect=_fake_agy), \
                 mock.patch.object(agy_checker, "measure_download_speed") as m_speed:
                summary = agy_vpn.quick_verify_saved_pool(pdir=self.tmpdir, timeout=2.0)

            m_speed.assert_not_called()
            self.assertFalse(summary["aborted"])
            self.assertEqual(summary["checked"], 2)
            self.assertEqual(summary["kept"], 1)
            self.assertEqual(summary["removed"], 1)
            st = agy_vpn.load_vpn_state(self.tmpdir)
            self.assertEqual(len(st["servers"]), 1)
            self.assertEqual(st["servers"][0]["name"], "alive")
            self.assertEqual(st["servers"][0]["ping_ms"], 75)
            self.assertEqual(st["servers"][0]["speed_kbps"], 2500.0)
        finally:
            stop_ok()

    def test_clear_saved_vpn_pool_and_menu_option_c(self):
        servers = [
            {"link": "socks5://127.0.0.1:1080#s1", "name": "DE-1", "protocol": "socks5", "country_code": "DE", "ping_ms": 100, "speed_kbps": 10000.0},
        ]
        agy_vpn.save_vpn_state({"enabled": True, "active_index": 0, "servers": servers}, pdir=self.tmpdir)
        healthy_file = os.path.join(self.tmpdir, "healthy_configs.txt")
        with open(healthy_file, "w", encoding="utf-8") as f:
            f.write("socks5://127.0.0.1:1080#s1\n")

        test_port = _free_port()
        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": "", "AGY_PROXY_DIR": self.tmpdir}, clear=False), \
             mock.patch.object(agy_panel, "_service_status", return_value=("LaunchAgent", False, False)), \
             mock.patch.object(agy_checker, "find_xray_binary", return_value="/usr/bin/xray"), \
             mock.patch.object(agy_panel, "_prompt", side_effect=["c", "0"]):
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                agy_panel.config_scanner_menu(preferred_port=test_port, pdir=self.tmpdir)

        st = agy_vpn.load_vpn_state(self.tmpdir)
        self.assertFalse(st["enabled"])
        self.assertEqual(st["servers"], [])
        self.assertFalse(os.path.exists(healthy_file))

    def test_disable_if_previous_boot_and_panel_exit_auto_disconnect(self):
        with mock.patch.object(agy_vpn, "get_boot_epoch", return_value=2000):
            # State saved from earlier boot (boot_time=1000) -> disabled
            agy_vpn.save_vpn_state(
                {
                    "enabled": True,
                    "active_index": 0,
                    "boot_time": 1000,
                    "servers": [{"link": "http://127.0.0.1:1080#s1", "name": "s1"}],
                },
                pdir=self.tmpdir,
            )
            self.assertTrue(agy_vpn.disable_if_previous_boot(self.tmpdir))
            self.assertFalse(agy_vpn.load_vpn_state(self.tmpdir)["enabled"])

            # State saved in current boot (boot_time=2000) -> preserved
            agy_vpn.save_vpn_state(
                {
                    "enabled": True,
                    "active_index": 0,
                    "boot_time": 2000,
                    "servers": [{"link": "http://127.0.0.1:1080#s1", "name": "s1"}],
                },
                pdir=self.tmpdir,
            )
            self.assertFalse(agy_vpn.disable_if_previous_boot(self.tmpdir))
            self.assertTrue(agy_vpn.load_vpn_state(self.tmpdir)["enabled"])

        # Panel exit disables active Built-in VPN automatically
        fake_st = {
            "proxy_running": True,
            "proxy_port": 8899,
            "service_enabled": False,
            "service_installed": False,
            "service_kind": "launchd",
            "ca_ready": True,
            "upstream_ok": True,
            "upstream_summary": "Built-in VPN [connected]: s1",
            "vpn_state": {"enabled": True, "active_index": 0, "servers": [{"link": "http://127.0.0.1:1080#s1", "name": "s1"}]},
            "vpn_runtime": {"enabled": True, "status": "connected", "active_name": "s1"},
            "app_running": False,
            "app_attached": False,
            "active_account": {"signed_in": False, "email": "", "fingerprint": "", "profile_name": ""},
            "saved_accounts": [],
        }
        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": ""}, clear=False), \
             mock.patch.object(agy_panel, "startup_with_checklist", return_value=(True, "ok", {"ok": True, "geo": {"ip": "1.1.1.1", "country_code": "DE"}})), \
             mock.patch.object(agy_panel, "collect_system_status", return_value=fake_st), \
             mock.patch("agy_version.check_for_updates", return_value=None), \
             mock.patch.object(agy_panel, "_prompt", side_effect=["0"]), \
             mock.patch.object(agy_vpn, "disable_builtin_vpn", return_value=(True, "off")) as m_dis:
            rc = agy_panel.run_interactive_panel(pdir=self.tmpdir)
        self.assertEqual(rc, 0)
        m_dis.assert_called_once()

    def test_clear_screen_emits_scrollback_erase(self):
        if sys.platform == "win32":
            self.skipTest("POSIX ANSI clear sequence test")
        import io
        buf = io.StringIO()
        buf.isatty = lambda: True
        with mock.patch.object(sys, "stdout", buf):
            agy_panel._clear_screen()
        emitted = buf.getvalue()
        self.assertIn("\033[2J", emitted)
        self.assertIn("\033[3J", emitted)
        self.assertLess(emitted.index("\033[2J"), emitted.index("\033[3J"))

    def test_single_instance_lock_prevents_duplicate_proxy_and_no_ping_pong(self):
        p1, _, stop_p1 = _start_mini_proxy(mode="http", tag="srv1")
        agy_vpn.save_vpn_state(
            {
                "enabled": True,
                "active_index": 0,
                "servers": [{"link": f"http://127.0.0.1:{p1}#srv1", "name": "srv1", "country_code": "DE"}],
            },
            pdir=self.tmpdir,
        )
        proxy_port = _free_port()
        proxy_script = os.path.join(_HERE, "agy_proxy.py")
        env = os.environ.copy()
        env["AGY_PROXY_DIR"] = self.tmpdir
        env.pop("AGY_UPSTREAM_PROXY", None)
        proc1 = subprocess.Popen(
            [sys.executable, proxy_script, "--port", str(proxy_port)],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        proc2 = None
        try:
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not agy_launcher.is_proxy_healthy(proxy_port):
                if proc1.poll() is not None:
                    self.fail(f"proc1 exited early: {proc1.stdout.read().decode('utf-8', 'replace')}")
                time.sleep(0.1)
            self.assertTrue(agy_launcher.is_proxy_healthy(proxy_port))

            # Launching a second agy_proxy.py in the same config dir must exit cleanly instead of binding fallback port
            proc2 = subprocess.run(
                [sys.executable, proxy_script, "--port", str(proxy_port)],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=8.0,
            )
            self.assertEqual(proc2.returncode, 0)
            st = agy_vpn.send_proxy_control(proxy_port, "/_agy_vpn_status", pdir=self.tmpdir)
            self.assertEqual(st["status"], "connected")
            self.assertEqual(st["active_name"], "srv1")
        finally:
            stop_p1()
            proc1.terminate()
            try:
                proc1.wait(timeout=3.0)
            except Exception:
                proc1.kill()
                proc1.wait(timeout=1.0)
            if proc1.stdout is not None:
                proc1.stdout.close()

    def test_startup_ping_checks_top_5_saved_servers_and_warns_when_dead(self):
        dead_port = _free_port()
        servers = [
            {"link": f"http://127.0.0.1:{dead_port}#s{i}", "name": f"s{i}", "country_code": "US"}
            for i in range(6)
        ]
        agy_vpn.save_vpn_state({"enabled": False, "active_index": 0, "servers": servers}, pdir=self.tmpdir)
        ok_diag = [agy_launcher.CheckResult("Python", True, "ok")]
        fake_ip = {"ok": True, "geo": {"ip": "1.2.3.4", "country_code": "AE"}, "antigravity_status": "ok"}

        with mock.patch.object(agy_launcher, "run_diagnostics", return_value=ok_diag), \
             mock.patch.object(agy_panel, "enable_proxy_service", return_value=(True, "ok", 8899)), \
             mock.patch.object(agy_launcher, "_list_antigravity_pids", return_value=[123]), \
             mock.patch.object(agy_launcher, "find_unattached_antigravity", return_value=[]), \
             mock.patch.object(agy_launcher, "is_process_attached", return_value=True), \
             mock.patch.object(agy_panel, "check_ip_deep", return_value=fake_ip), \
             mock.patch.object(agy_checker, "probe_reach", return_value=("error", 0, "timeout")):
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok, msg, _ = agy_panel.startup_with_checklist(preferred_port=8899, pdir=self.tmpdir, check_ip=True)
        out = buf.getvalue()
        self.assertTrue(ok)
        self.assertIn("0/5", out)
        self.assertIn("WARN:", msg)
        self.assertIn("0/5", msg)

    def test_scanner_menu_numbered_controls_work(self):
        servers = [
            {"link": "socks5://127.0.0.1:1080#s1", "name": "DE-1", "protocol": "socks5", "country_code": "DE", "ping_ms": 100, "speed_kbps": 10000.0},
            {"link": "socks5://127.0.0.1:1081#s2", "name": "NL-2", "protocol": "socks5", "country_code": "NL", "ping_ms": 120, "speed_kbps": 8000.0},
        ]
        agy_vpn.save_vpn_state({"enabled": False, "active_index": 0, "servers": servers}, pdir=self.tmpdir)
        test_port = _free_port()
        with mock.patch.dict(os.environ, {"AGY_UPSTREAM_PROXY": "", "AGY_PROXY_DIR": self.tmpdir}, clear=False), \
             mock.patch.object(agy_panel, "_service_status", return_value=("LaunchAgent", False, False)), \
             mock.patch.object(agy_checker, "find_xray_binary", return_value="/usr/bin/xray"), \
             mock.patch.object(agy_vpn, "quick_verify_saved_pool", return_value={"checked": 2, "kept": 2, "removed": 0, "aborted": False, "removed_names": []}), \
             mock.patch.object(agy_vpn, "switch_vpn_server", return_value=(True, "on", {})) as m_sw, \
             mock.patch.object(agy_panel, "check_ip_deep", return_value={"ok": True, "geo": {"ip": "1.1.1.1", "country_code": "DE"}}), \
             mock.patch.object(agy_panel, "_prompt", side_effect=["4", "5", "2", "8", "0"]):
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                agy_panel.config_scanner_menu(preferred_port=test_port, pdir=self.tmpdir)
        out = buf.getvalue()
        self.assertIn("[4] Turn ON Built-in VPN", out)
        self.assertIn("[8] Clear saved servers", out)
        self.assertIn("[9] Settings & Export", out)
        self.assertEqual(m_sw.call_count, 2)
        self.assertEqual(agy_vpn.load_vpn_state(self.tmpdir)["servers"], [])

    def test_degraded_pool_backoff_prevents_tight_failover_loop(self):
        dead_port = _free_port()
        agy_vpn.save_vpn_state(
            {
                "enabled": True,
                "active_index": 0,
                "servers": [
                    {
                        "link": f"socks5://127.0.0.1:{dead_port}#dead",
                        "name": "dead-1",
                        "protocol": "socks5",
                    }
                ],
            },
            pdir=self.tmpdir,
        )
        sup = agy_vpn.VpnSupervisor(pdir=self.tmpdir, listen_port=_free_port())
        with mock.patch.object(agy_vpn, "DEGRADED_RETRY_SEC", 10.0), \
             mock.patch.object(agy_vpn, "detect_tun_interface_ip", return_value="172.19.0.1"), \
             mock.patch.object(sup, "_failover", wraps=sup._failover) as m_failover:
            sup.start(initial_wait=None)
            try:
                self.assertEqual(sup.status()["status"], "degraded")
                self.assertIn("172.19.0.1", sup.status()["last_error"])
                self.assertEqual(sup.status()["tun_conflict"], "172.19.0.1")
                time.sleep(1.3)
                # Must NOT enter a 1-second infinite _failover loop while degraded
                self.assertEqual(m_failover.call_count, 0)
            finally:
                sup.stop()

    def test_detect_tun_interface_ip_and_orphan_cleanup(self):
        orphan = os.path.join(self.tmpdir, "agy_vpn_orphan123.json")
        keep = os.path.join(self.tmpdir, "vpn_state.json")
        with open(orphan, "w", encoding="utf-8") as f:
            f.write("{}")
        with open(keep, "w", encoding="utf-8") as f:
            f.write("{}")
        removed = agy_vpn.cleanup_orphan_vpn_configs(self.tmpdir)
        self.assertEqual(removed, 1)
        self.assertFalse(os.path.exists(orphan))
        self.assertTrue(os.path.exists(keep))

        fake_sock = mock.MagicMock()
        fake_sock.__enter__.return_value = fake_sock
        fake_sock.getsockname.return_value = ("172.19.0.1", 12345)
        with mock.patch.object(socket, "socket", return_value=fake_sock):
            self.assertEqual(agy_vpn.detect_tun_interface_ip(), "172.19.0.1")

        fake_sock.getsockname.return_value = ("192.168.1.50", 12345)
        with mock.patch.object(socket, "socket", return_value=fake_sock):
            self.assertEqual(agy_vpn.detect_tun_interface_ip(), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
