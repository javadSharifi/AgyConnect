#!/usr/bin/env python3
"""Tests for agy_checker.py, agy_browser_region.py, and agy_panel.py scanner commands."""
import base64
import hashlib
import http.server
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import agy_browser_region  # noqa: E402
import agy_checker  # noqa: E402
import agy_panel  # noqa: E402
import agy_proxy  # noqa: E402


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _RecorderSink:
    def __init__(self):
        self.writes = []

    def write(self, data):
        self.writes.append(bytes(data))
        return len(data)


def _fake_hello(n):
    payload = bytes(i & 0xFF for i in range(5, 5 + n))
    return bytes([22, 3, 1, (n >> 8) & 0xFF, n & 0xFF]) + payload


class TestLinkAndBaseParsing(unittest.TestCase):
    def test_parse_links_all_protocols(self):
        vmess = "vmess://" + base64.b64encode(json.dumps({
            "ps": "vm", "add": "h.example", "port": "443", "id": "u1",
            "net": "ws", "host": "h.example", "path": "/p", "tls": "tls", "sni": "s.example",
        }).encode("utf-8")).decode("ascii")
        ss_ui = base64.urlsafe_b64encode(b"aes-128-gcm:pw").decode("ascii").rstrip("=")
        ss_leg = base64.urlsafe_b64encode(b"aes-128-gcm:pw@5.6.7.8:8388").decode("ascii").rstrip("=")

        cases = [
            ("vless://00000000-0000-4000-8000-000000000001@203.0.113.10:2096?encryption=none&security=tls&sni=a.workers.dev&fp=chrome&type=ws&host=a.workers.dev&path=%2Fp#cf-wd",
             "cf-wd", "vless", "203.0.113.10"),
            ("trojan://pass%24word@t.example:443?security=tls&sni=t.example&type=grpc&serviceName=g#tr",
             "tr", "trojan", "t.example"),
            (vmess, "vm", "vmess", "h.example"),
            (f"ss://{ss_ui}@1.2.3.4:8388#ss1", "ss1", "shadowsocks", "1.2.3.4"),
            (f"ss://{ss_leg}#old", "old", "shadowsocks", "5.6.7.8"),
        ]
        for link, want_name, want_proto, want_addr in cases:
            name, out = agy_checker.parse_link(link)
            self.assertEqual(name, want_name)
            self.assertEqual(out["protocol"], want_proto)
            self.assertEqual(out["settings"]["address"], want_addr)

        name, pout = agy_checker.parse_link("socks5://127.0.0.1:1080#local-socks")
        self.assertEqual(name, "local-socks")
        self.assertEqual(pout["_direct_proxy"], "socks5://127.0.0.1:1080")

        for bad in ("hysteria2://x@h:1", "vless://u@h:1?type=kcp", "ss://abc@h:1?plugin=x"):
            with self.assertRaises(ValueError):
                agy_checker.parse_link(bad)

    def test_extract_links_plain_base64_and_bare_ips(self):
        plain = "vless://a@h:1#x\nvless://a@h:1#dup\nfoo\nss://b@h:2\nsocks5://1.2.3.4:1080"
        self.assertEqual(len(agy_checker.extract_links(plain)), 3)
        b64 = base64.b64encode(plain.encode("utf-8")).decode("ascii")
        self.assertEqual(len(agy_checker.extract_links(b64)), 3)

        ips_text = "188.114.97.6\n188.114.97.6\n104.18.1.1:443\nnot-an-ip"
        self.assertEqual(agy_checker.extract_links(ips_text, allow_bare_ips=False), [])
        self.assertEqual(agy_checker.extract_links(ips_text, allow_bare_ips=True), ["188.114.97.6", "104.18.1.1:443"])

    def test_chain_and_clean_ip_and_export(self):
        base = "vless://u@w.example.workers.dev:443?security=tls&type=ws&path=%2F#w"
        b = agy_checker.parse_base(base)
        prof = agy_checker.AntiDpiProfile(enabled=True, clean_ip="188.114.97.6")
        agy_checker.apply_profile(b.entry_hops(), prof)
        hop = b.outs[0]
        self.assertEqual(agy_checker.addr_port(hop)[0], "188.114.97.6")
        self.assertEqual(hop["streamSettings"]["tlsSettings"]["serverName"], "w.example.workers.dev")
        self.assertEqual(hop["streamSettings"]["wsSettings"]["host"], "w.example.workers.dev")

        free = "trojan://pw@t.example:443?security=tls&sni=t.example#free"
        for flavor in ("patt", "std"):
            raw = agy_checker.export_xray_json(
                free, base_text=base, profile=agy_checker.AntiDpiProfile(enabled=True), flavor=flavor
            )
            cfg = json.loads(raw)
            outs = cfg["outbounds"]
            self.assertEqual([o["tag"] for o in outs], ["proxy", "chain-base", "direct", "block"])
            self.assertEqual(outs[0]["streamSettings"]["sockopt"]["dialerProxy"], "chain-base")
            self.assertIn("servers", outs[0]["settings"])
            self.assertIn("vnext", outs[1]["settings"])
            self.assertEqual("finalmask" in outs[1]["streamSettings"], flavor == "patt")
            self.assertNotIn("finalmask", outs[0]["streamSettings"])

    def test_extract_profile_spellings(self):
        suites = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"
        fm = '{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["1"],"delays":["0"],"maxSplit":"0"}}]}'
        link = (
            "vless://u@h.example:443?security=tls&type=ws&path=%2F&fp=unsafe&alpn=http%2F1.1"
            f"&CipherSuites={suites}&fm={urllib.parse.quote(fm)}#x"
        )
        p = agy_checker.extract_profile(link)
        self.assertEqual(p.fingerprint, "unsafe")
        self.assertEqual(p.alpn, "http/1.1")
        self.assertEqual(p.cipher_suites, suites)
        self.assertIn("tlshello", p.finalmask)


class TestFragmenter(unittest.TestCase):
    def test_fragment_post_values_byte_for_byte(self):
        cfgs = agy_checker.parse_finalmask(json.loads(agy_checker.DEFAULT_FINALMASK))
        self.assertEqual(len(cfgs), 2)
        hello = _fake_hello(300)
        rec = _RecorderSink()
        w = agy_checker.chain_writers(cfgs, rec)
        w.write(hello)

        # Mask 1 splits ClientHello into [0, 104, 1, 1, ...] merged;
        # Mask 2 cuts that single write into 114 bytes + 1-byte chunks up to maxSplit=11.
        self.assertEqual(len(rec.writes), 11)
        self.assertEqual(len(rec.writes[0]), 114)
        self.assertEqual(len(rec.writes[1]), 1)
        self.assertEqual(len(rec.writes[9]), 1)

        wire = b"".join(rec.writes)
        lens = []
        reassembled = bytearray()
        pos = 0
        while pos < len(wire):
            self.assertEqual(wire[pos:pos + 3], b"\x16\x03\x01")
            l = (wire[pos + 3] << 8) | wire[pos + 4]
            lens.append(l)
            reassembled.extend(wire[pos + 5:pos + 5 + l])
            pos += 5 + l
        self.assertEqual(lens[:3], [0, 104, 1])
        self.assertEqual(len(lens), 2 + 196)
        self.assertEqual(bytes(reassembled), hello[5:])

        # Subsequent writes pass through unfragmented
        before = len(rec.writes)
        w.write(b"application data that must not be split")
        self.assertEqual(len(rec.writes), before + 1)

    def test_frag_proxy_real_tls_handshake(self):
        tmpdir = tempfile.mkdtemp(prefix="agy_frag_test_")
        try:
            key = os.path.join(tmpdir, "srv.key")
            crt = os.path.join(tmpdir, "srv.crt")
            openssl = agy_proxy._find_openssl() or "openssl"
            subprocess.run(
                [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=localhost"],
                check=True, capture_output=True,
            )
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(crt, key)

            class _Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")

                def log_message(self, *args):
                    pass

            httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
            httpd.socket = srv_ctx.wrap_socket(httpd.socket, server_side=True)
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()

            fm = json.loads(agy_checker.DEFAULT_FINALMASK.replace('["0", "104", "1"]', '["1", "104", "1"]'))
            cfgs = agy_checker.parse_finalmask(fm)
            with agy_checker.FragProxy("127.0.0.1", httpd.server_port, cfgs) as fp:
                cli_ctx = ssl.create_default_context(cafile=crt)
                cli_ctx.check_hostname = False
                with socket.create_connection(("127.0.0.1", fp.port), timeout=3.0) as raw:
                    with cli_ctx.wrap_socket(raw, server_hostname="localhost") as ssock:
                        ssock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        resp = ssock.recv(4096)
                        self.assertIn(b"200 OK", resp)
            httpd.shutdown()
            httpd.server_close()
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestSocksAndProbes(unittest.TestCase):
    def test_socks5_tunnel_and_probes(self):
        # Spin up a tiny local HTTP server + minimal SOCKS5 proxy server
        responses = {"reach": 400, "ag": 401, "upd": 200}

        class _TargetHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if "generativelanguage" in self.path:
                    self.send_response(responses["reach"])
                elif "ipwho" in self.path:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps({
                        "ip": "203.0.113.5", "country_code": "DE", "country": "Germany",
                        "city": "Berlin", "connection": {"isp": "Home Fiber"},
                    }).encode("utf-8"))
                    return
                elif "ipify" in self.path:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"ip":"203.0.113.5"}')
                    return
                else:
                    self.send_response(responses["upd"])
                self.end_headers()

            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or 0)
                if ln:
                    self.rfile.read(ln)
                self.send_response(responses["ag"])
                self.end_headers()

            def log_message(self, *args):
                pass

        target_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        threading.Thread(target=target_srv.serve_forever, daemon=True).start()
        tport = target_srv.server_port

        # Minimal SOCKS5 server forwarding everything to 127.0.0.1:tport
        socks_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socks_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        socks_srv.bind(("127.0.0.1", 0))
        socks_srv.listen(32)
        sport = socks_srv.getsockname()[1]
        stop_flag = threading.Event()

        def _socks_loop():
            socks_srv.settimeout(0.3)
            while not stop_flag.is_set():
                try:
                    c, _ = socks_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                def _handle(cli):
                    up = None
                    try:
                        hdr = cli.recv(2)
                        if len(hdr) < 2:
                            return
                        cli.recv(hdr[1])
                        cli.sendall(b"\x05\x00")
                        req = cli.recv(4)
                        atyp = req[3]
                        if atyp == 1:
                            cli.recv(4)
                        elif atyp == 3:
                            ln = cli.recv(1)[0]
                            cli.recv(ln)
                        elif atyp == 4:
                            cli.recv(16)
                        cli.recv(2)
                        up = socket.create_connection(("127.0.0.1", tport), timeout=2.0)
                        cli.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

                        def _pipe(a, b):
                            try:
                                while True:
                                    d = a.recv(8192)
                                    if not d:
                                        break
                                    b.sendall(d)
                            except OSError:
                                pass
                            finally:
                                try:
                                    b.shutdown(socket.SHUT_WR)
                                except OSError:
                                    pass

                        t1 = threading.Thread(target=_pipe, args=(cli, up), daemon=True)
                        t2 = threading.Thread(target=_pipe, args=(up, cli), daemon=True)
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

                threading.Thread(target=_handle, args=(c,), daemon=True).start()

        threading.Thread(target=_socks_loop, daemon=True).start()

        try:
            base_url = f"http://127.0.0.1:{tport}"
            fake_probes = (
                {"name": "cloudcode-pa", "method": "POST", "url": f"{base_url}/v1internal:loadCodeAssist", "body": b"{}", "want": 401},
                {"name": "ag-updater", "method": "GET", "url": f"{base_url}/upd", "body": None, "want": 200},
            )
            with mock.patch.object(agy_checker, "REACH_URL", f"{base_url}/generativelanguage"), \
                 mock.patch.object(agy_checker, "ANTIGRAVITY_PROBES", fake_probes), \
                 mock.patch.object(agy_checker, "probe_geo", return_value={
                     "geo": {"ip": "203.0.113.5", "country_code": "DE", "country": "Germany", "city": "Berlin", "isp": "Home Fiber"},
                     "ipv4": "203.0.113.5", "geo_error": "", "is_datacenter": False, "is_ipv6": False, "is_restricted": False,
                 }):
                results = agy_checker.scan_configs(
                    f"socks5://127.0.0.1:{sport}#good-socks\nsocks5://127.0.0.1:1#dead-socks\n",
                    need="antigravity",
                    timeout=2.0,
                )
                self.assertEqual(len(results), 2)
                self.assertEqual(results[0].status, "ok")
                self.assertEqual(results[0].name, "good-socks")
                self.assertEqual(results[0].country_code, "DE")
                self.assertEqual(results[1].status, "error")

                # Export healthy links & base64 & json
                links_out = agy_checker.export_results(results, fmt="links", only_ok=True)
                self.assertEqual(links_out.strip(), f"socks5://127.0.0.1:{sport}#good-socks")
                b64_out = agy_checker.export_results(results, fmt="base64", only_ok=True)
                self.assertEqual(base64.b64decode(b64_out.strip()).decode("utf-8"), links_out.strip())

                # 403 -> blocked
                responses["ag"] = 403
                res_blk = agy_checker.scan_configs(f"socks5://127.0.0.1:{sport}#blk", need="antigravity", timeout=2.0)
                self.assertEqual(res_blk[0].status, "blocked")
                self.assertIn("403", res_blk[0].err)
        finally:
            stop_flag.set()
            socks_srv.close()
            target_srv.shutdown()
            target_srv.server_close()


class TestBrowserRegionHelpers(unittest.TestCase):
    def test_verdicts_and_timers_and_cookies(self):
        self.assertEqual(agy_browser_region.studio_verdict("https://aistudio.google.com/docs/available-regions", ""), ("blocked", True))
        self.assertEqual(agy_browser_region.studio_verdict("https://aistudio.google.com/welcome", ""), ("signin", True))
        self.assertEqual(agy_browser_region.studio_verdict("https://aistudio.google.com/prompts/new_chat", "Playground"), ("", True))
        self.assertEqual(agy_browser_region.gemini_verdict("https://gemini.google.com/", "Gemini isn't currently supported in your country."), ("blocked", True))
        self.assertEqual(agy_browser_region.gemini_verdict("https://gemini.google.com/app", "Gemini Hi"), ("", True))

        self.assertEqual(agy_browser_region.verdict_of("both", studio="ok", gemini="blocked"), "blocked")
        self.assertEqual(agy_browser_region.verdict_of("antigravity", antigravity="ok"), "ok")
        self.assertEqual(agy_browser_region.verdict_of("all", studio="ok", gemini="ok", antigravity="ok"), "ok")
        self.assertEqual(agy_browser_region.verdict_of("all", studio="ok", gemini="ok", antigravity="error"), "error")

        pt = agy_browser_region.PersistTimer()
        self.assertFalse(pt.holds(True, 5.0, now=10.0))
        self.assertFalse(pt.holds(True, 5.0, now=14.0))
        self.assertTrue(pt.holds(True, 5.0, now=15.0))
        self.assertFalse(pt.holds(False, 5.0, now=16.0))
        self.assertFalse(pt.holds(True, 5.0, now=17.0))

        cookies = [
            {"name": "SID", "value": "x", "domain": ".google.com", "expires": 1900000000, "size": 5},
            {"name": "SAPISID", "value": "y", "domain": ".google.com", "expires": -1},
            {"name": "CHIPS", "value": "z", "partitionKey": {"topLevelSite": "https://a"}},
        ]
        self.assertTrue(agy_browser_region.has_auth_cookies(cookies))
        sanitized = agy_browser_region.cookie_params(cookies)
        self.assertEqual(len(sanitized), 2)
        self.assertNotIn("size", sanitized[0])
        self.assertNotIn("expires", sanitized[1])

    def test_cdp_websocket_client_roundtrip(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def _ws_server():
            c, _ = srv.accept()
            try:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    buf += c.recv(4096)
                key = ""
                for line in buf.decode("ascii").split("\r\n"):
                    if line.lower().startswith("sec-websocket-key:"):
                        key = line.split(":", 1)[1].strip()
                accept = base64.b64encode(
                    hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                ).decode("ascii")
                c.sendall(
                    f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode("ascii")
                )
                # Read masked client frame
                b1, b2 = c.recv(2)
                ln = b2 & 0x7F
                mask = c.recv(4)
                payload = bytearray(c.recv(ln))
                for i in range(ln):
                    payload[i] ^= mask[i & 3]
                req = json.loads(bytes(payload).decode("utf-8"))
                resp = json.dumps({"id": req["id"], "result": {"echo": req["method"]}}).encode("utf-8")
                c.sendall(bytes([0x81, len(resp)]) + resp)
            finally:
                c.close()

        t = threading.Thread(target=_ws_server, daemon=True)
        t.start()
        try:
            ws = agy_browser_region._CDPWebSocket(f"ws://127.0.0.1:{port}/devtools/browser/1", timeout=3.0)
            ws.send_json({"id": 7, "method": "Browser.getVersion"})
            reply = ws.recv_json()
            self.assertEqual(reply, {"id": 7, "result": {"echo": "Browser.getVersion"}})
            ws.close()
        finally:
            srv.close()


class TestPanelScannerCLI(unittest.TestCase):
    def test_cli_scan_and_check_ip(self):
        tmpdir = tempfile.mkdtemp(prefix="agy_panel_scan_")
        try:
            in_file = os.path.join(tmpdir, "list.txt")
            out_file = os.path.join(tmpdir, "ok.txt")
            with open(in_file, "w", encoding="utf-8") as f:
                f.write("socks5://127.0.0.1:1080#s1\n")

            fake_res = [agy_checker.ConfigResult(
                index=0, name="s1", link="socks5://127.0.0.1:1080#s1", protocol="socks5",
                status="ok", ms=42, antigravity="ok", ip="1.2.3.4", country_code="DE", isp="Fiber",
            )]
            with mock.patch.object(agy_checker, "scan_configs", return_value=fake_res), \
                 mock.patch.dict(os.environ, {"AGY_PROXY_DIR": tmpdir}):
                rc = agy_panel.main(["scan", in_file, "--out", out_file, "--only-ok"])
                self.assertEqual(rc, 0)
                with open(out_file, encoding="utf-8") as f:
                    self.assertEqual(f.read().strip(), "socks5://127.0.0.1:1080#s1")

            fake_rep = {
                "ok": True,
                "proxy_used": "direct",
                "geo": {"ip": "1.2.3.4", "country": "Germany", "country_code": "DE", "city": "Berlin", "isp": "Fiber"},
                "ipv4": "1.2.3.4",
                "geo_error": None,
                "google_ok": True,
                "google_ms": 55,
                "google_error": None,
                "antigravity_status": "ok",
                "antigravity_error": "",
                "warnings": [],
            }
            with mock.patch.object(agy_panel, "check_ip_deep", return_value=fake_rep):
                rc2 = agy_panel.main(["check-ip"])
                self.assertEqual(rc2, 0)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_configs_file_comments_and_auto_save(self):
        tmpdir = tempfile.mkdtemp(prefix="agy_cfg_file_")
        try:
            cfg_path = os.path.join(tmpdir, "configs.txt")
            agy_checker.ensure_configs_file(cfg_path)
            # Template comments (including example vless:// / 188.114.97.6) must yield 0 configs
            self.assertEqual(agy_checker.count_configs_in_file(cfg_path, allow_bare_ips=True), 0)

            with open(cfg_path, "a", encoding="utf-8") as f:
                f.write("\n# user comment vless://ignored\n")
                f.write("socks5://127.0.0.1:1080#my-remark\n")
                f.write("188.114.97.6\n")
            self.assertEqual(agy_checker.count_configs_in_file(cfg_path, allow_bare_ips=True), 2)
            self.assertEqual(agy_checker.count_configs_in_file(cfg_path, allow_bare_ips=False), 1)

            res = [
                agy_checker.ConfigResult(0, "good", "socks5://127.0.0.1:1080#good", "socks5", "ok", ms=30),
                agy_checker.ConfigResult(1, "bad", "socks5://127.0.0.1:9999#bad", "socks5", "error", err="timeout"),
            ]
            saved = agy_panel._save_healthy_configs(res, cfg_path, tmpdir)
            self.assertTrue(saved)
            with open(saved[0], encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "socks5://127.0.0.1:1080#good")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_startup_with_checklist_and_auto_xray_download(self):
        tmpdir = tempfile.mkdtemp(prefix="agy_startup_chk_")
        try:
            ok_diag = [agy_panel.agy_launcher.CheckResult("Python", True, "ok")]
            fake_ip = {
                "ok": True,
                "geo": {"ip": "1.2.3.4", "country_code": "DE"},
                "antigravity_status": "ok",
                "google_ms": 40,
            }
            with mock.patch.object(agy_panel.agy_launcher, "run_diagnostics", return_value=ok_diag), \
                 mock.patch.object(agy_panel, "enable_proxy_service", return_value=(True, "ok", 8899)), \
                 mock.patch.object(agy_panel.agy_launcher, "_list_antigravity_pids", return_value=[123]), \
                 mock.patch.object(agy_panel.agy_launcher, "find_unattached_antigravity", return_value=[]), \
                 mock.patch.object(agy_panel.agy_launcher, "is_process_attached", return_value=True), \
                 mock.patch.object(agy_panel, "check_ip_deep", return_value=fake_ip):
                ok, msg, rep = agy_panel.startup_with_checklist(preferred_port=8899, pdir=tmpdir, check_ip=True)
                self.assertTrue(ok, msg)
                self.assertEqual(rep["geo"]["ip"], "1.2.3.4")

            with mock.patch.object(agy_checker, "install_xray", return_value=os.path.join(tmpdir, "bin", "xray")) as m_inst:
                ok_x, msg_x = agy_panel._interactive_install_xray(tmpdir, auto=True)
                self.assertTrue(ok_x)
                self.assertIn("Installed xray", msg_x)
                m_inst.assert_called_once()

            # _read_smart_input: single URL returns immediately without requiring extra blank line
            with mock.patch.object(agy_panel, "_prompt", side_effect=["https://example.com/sub.txt"]):
                self.assertEqual(agy_panel._read_smart_input(), "https://example.com/sub.txt")

            # Multi-line paste stops on blank line
            with mock.patch.object(agy_panel, "_prompt", side_effect=["vless://a@h:1", "trojan://b@h:2", ""]):
                self.assertEqual(agy_panel._read_smart_input(), "vless://a@h:1\ntrojan://b@h:2")

            # source_urls includes top100 + verified/fast/secure/all/heavy + base64 fallback
            t100 = agy_checker.source_urls("top100")
            self.assertIn("top100.txt", t100[0])
            ver = agy_checker.source_urls("verified")
            self.assertTrue(any("verified/configs_base64.txt" in u for u in ver))
            for tier in ("fast", "secure", "all", "heavy"):
                self.assertTrue(any(f"{tier}/configs.txt" in u for u in agy_checker.source_urls(tier)))

            # Error log writes English message + traceback to both AGY_KIT_DIR and AGY_PROXY_DIR
            kit_dir = os.path.join(tmpdir, "kit")
            os.makedirs(kit_dir, exist_ok=True)
            with mock.patch.dict(os.environ, {"AGY_KIT_DIR": kit_dir, "AGY_PROXY_DIR": tmpdir}, clear=False):
                try:
                    raise RuntimeError("boom-test-detail")
                except RuntimeError as exc:
                    formatted = agy_panel._report_error(
                        "unit-test",
                        "Test failure in English.",
                        exc=exc,
                        pdir=tmpdir,
                    )
                self.assertIn("Test failure in English.", formatted)
                kit_log = os.path.join(kit_dir, "agy-kit.log")
                p_log = os.path.join(tmpdir, "agy-kit.log")
                self.assertTrue(os.path.isfile(kit_log))
                self.assertTrue(os.path.isfile(p_log))
                with open(kit_log, encoding="utf-8") as f:
                    log_txt = f.read()
                self.assertIn("[ERROR] [unit-test] Test failure in English.", log_txt)
                self.assertIn("RuntimeError: boom-test-detail", log_txt)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_scanner_menu_browser_fallback_and_input_cancel(self):
        # _read_smart_input cancels on '0', '0 ', 'c', 'c ', or ''
        for tok in ("0", "0 ", "c", "c ", ""):
            with mock.patch.object(agy_panel, "_prompt", side_effect=[tok]):
                self.assertEqual(agy_panel._read_smart_input(), "")

        # _is_browser_session_error matches BrowserRegionError and expired-session CheckerError only
        self.assertTrue(agy_panel._is_browser_session_error(
            agy_panel.agy_browser_region.BrowserRegionError("Saved Google browser session expired; run browser-login again.")
        ))
        self.assertTrue(agy_panel._is_browser_session_error(
            agy_checker.CheckerError("Google browser session expired during scan; run browser-login again.")
        ))
        self.assertFalse(agy_panel._is_browser_session_error(
            agy_checker.CheckerError("No valid vless/vmess/trojan/ss/proxy links found.")
        ))

        tmpdir = tempfile.mkdtemp(prefix="agy_scan_fb_")
        try:
            cfg_path = os.path.join(tmpdir, "configs.txt")
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write("socks5://127.0.0.1:1080#s1\n")

            fake_res = [agy_checker.ConfigResult(
                index=0, name="s1", link="socks5://127.0.0.1:1080#s1", protocol="socks5",
                status="ok", ms=35, antigravity="ok", ip="1.2.3.4", country_code="DE", isp="Fiber",
            )]
            calls = []

            def fake_scan(raw_text, **kwargs):
                calls.append((kwargs.get("mode"), kwargs.get("need")))
                if kwargs.get("mode") == "browser":
                    raise agy_panel.agy_browser_region.BrowserRegionError(
                        "Saved Google browser session expired; run browser-login again."
                    )
                return fake_res

            with mock.patch.object(agy_panel, "_clear_screen"), \
                 mock.patch.object(agy_panel, "collect_system_status", return_value={}), \
                 mock.patch.object(agy_panel, "print_status_banner"), \
                 mock.patch.object(agy_checker, "find_xray_binary", return_value="/usr/bin/xray"), \
                 mock.patch.object(agy_panel, "_resolve_configs_file", return_value=(cfg_path, 1, True)), \
                 mock.patch.object(agy_panel.agy_browser_region, "has_browser_session", return_value=True), \
                 mock.patch.object(agy_checker, "scan_configs", side_effect=fake_scan), \
                 mock.patch.object(agy_panel, "_prompt", side_effect=["1", "", "0"]):
                agy_panel.config_scanner_menu(pdir=tmpdir)

            self.assertEqual(calls, [("browser", "all"), ("fast", "antigravity")])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_detect_external_system_proxy_and_check_ip_deep_route(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        ext_port = srv.getsockname()[1]
        tmpdir = tempfile.mkdtemp(prefix="agy_ext_px_")
        try:
            with mock.patch("urllib.request.getproxies", return_value={"https": "http://127.0.0.1:8899"}):
                self.assertIsNone(agy_panel._detect_external_system_proxy(tmpdir))

            ext_url = f"http://127.0.0.1:{ext_port}"
            with mock.patch("urllib.request.getproxies", return_value={"https": ext_url}):
                self.assertEqual(agy_panel._detect_external_system_proxy(tmpdir), ext_url)

                with mock.patch.dict(os.environ, {"AGY_VPN_MAINTENANCE": "1", "AGY_UPSTREAM_PROXY": ""}, clear=False), \
                     mock.patch.object(agy_checker, "probe_reach", return_value=("ok", 45, "")) as m_reach, \
                     mock.patch.object(agy_checker, "probe_antigravity", return_value=("ok", "")) as m_ag, \
                     mock.patch.object(agy_checker, "probe_geo", return_value={"geo": {"ip": "203.0.113.5", "country_code": "DE"}, "is_restricted": False}):
                    rep = agy_panel.check_ip_deep(pdir=tmpdir)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["proxy_used"], f"System Proxy ({ext_url})")
            m_reach.assert_called_once()
            self.assertEqual(m_reach.call_args[0][0], ext_url)
            self.assertEqual(m_ag.call_args[0][0], ext_url)
        finally:
            srv.close()
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestDohFallback(unittest.TestCase):
    def test_create_connection_falls_back_to_doh_on_gaierror(self):
        import socket
        import agy_proxy

        fake_sock = mock.MagicMock()

        def fake_create_conn(addr, timeout=10.0):
            host, port = addr
            if host == "cloudcode-pa.googleapis.com":
                raise socket.gaierror(11001, "getaddrinfo failed")
            if host == "142.250.1.1":
                return fake_sock
            raise AssertionError(f"unexpected host: {host}")

        with mock.patch("socket.create_connection", side_effect=fake_create_conn), \
             mock.patch.object(agy_checker, "_resolve_doh", return_value=["142.250.1.1"]) as m_doh:
            sock = agy_checker._create_connection_with_doh("cloudcode-pa.googleapis.com", 443, timeout=5.0)
        self.assertIs(sock, fake_sock)
        m_doh.assert_called_once()

        self.assertFalse(agy_checker._is_resolvable_domain("127.0.0.1"))
        self.assertFalse(agy_checker._is_resolvable_domain("localhost"))
        self.assertTrue(agy_checker._is_resolvable_domain("cloudcode-pa.googleapis.com"))

        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror(11001, "getaddrinfo failed")), \
             mock.patch.object(
                 agy_proxy,
                 "_resolve_doh_infos",
                 return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("142.250.1.1", 443))],
             ) as m_p_doh, \
             mock.patch("socket.socket", return_value=fake_sock):
            psock = agy_proxy.connect_addrs("cloudcode-pa.googleapis.com", 443, budget=2.0)
        self.assertIs(psock, fake_sock)
        fake_sock.connect.assert_called_once_with(("142.250.1.1", 443))
        m_p_doh.assert_called_once()

    def test_frag_proxy_idle_connection_survival(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        target_port = srv.getsockname()[1]
        stop_ev = threading.Event()

        def echo_loop():
            srv.settimeout(0.2)
            while not stop_ev.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    while True:
                        data = c.recv(1024)
                        if not data:
                            break
                        c.sendall(data)
                finally:
                    c.close()

        th = threading.Thread(target=echo_loop, daemon=True)
        th.start()
        cfg = agy_checker.FragCfg(
            hello=False,
            p_from=1,
            p_to=3,
            len_min=[2],
            len_max=[4],
            del_min=[0],
            del_max=[1],
            split_min=0,
            split_max=0,
        )
        fp = agy_checker.FragProxy("127.0.0.1", target_port, [cfg])
        fp.start()
        try:
            with socket.create_connection(("127.0.0.1", fp.port), timeout=2.0) as cli:
                # Remain idle before sending first bytes to ensure FragProxy does not drop idle connections
                time.sleep(0.35)
                cli.sendall(b"PING-FRAG")
                cli.shutdown(socket.SHUT_WR)
                resp = b""
                while len(resp) < len(b"PING-FRAG"):
                    chunk = cli.recv(64)
                    if not chunk:
                        break
                    resp += chunk
                self.assertEqual(resp, b"PING-FRAG")
        finally:
            fp.close()
            stop_ev.set()
            srv.close()
            th.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
