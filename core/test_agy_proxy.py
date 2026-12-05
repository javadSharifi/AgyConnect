#!/usr/bin/env python3
"""Test suite for AgyConnect (proxy, HTTP framing, TLS, passthrough, wrapper)."""
import gzip
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

# Isolate test HOME before importing agy_proxy so import-time setup never
# touches the user's real ~/.config/agy-proxy directory.
_TEST_TMP = tempfile.mkdtemp(prefix="agy_proxy_test_")
os.environ["HOME"] = _TEST_TMP
os.environ["AGY_PROXY_DIR"] = os.path.join(_TEST_TMP, ".config", "agy-proxy")

import agy_proxy  # noqa: E402


def tearDownModule():
    shutil.rmtree(_TEST_TMP, ignore_errors=True)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _recv_http_head(sock, timeout=5.0):
    sock.settimeout(timeout)
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = sock.recv(4096)
        if not d:
            break
        buf += d
    if b"\r\n\r\n" not in buf:
        return buf, b""
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head, rest


def _read_exact(sock, initial, n, timeout=5.0):
    sock.settimeout(timeout)
    buf = bytearray(initial)
    while len(buf) < n:
        d = sock.recv(4096)
        if not d:
            break
        buf.extend(d)
    return bytes(buf[:n]), bytes(buf[n:])


def _read_until_eof(sock, initial=b"", timeout=5.0):
    sock.settimeout(timeout)
    buf = bytearray(initial)
    while True:
        d = sock.recv(4096)
        if not d:
            break
        buf.extend(d)
    return bytes(buf)


def _gen_test_server_ctx(host="daily-cloudcode-pa.googleapis.com"):
    """Create an SSLContext for mock upstream TLS servers signed by test CA."""
    agy_proxy.ensure_ca()
    key, crt = agy_proxy.gen_leaf(host)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    return ctx


class ProxyServerFixture:
    """Runs agy_proxy's accept loop on a random loopback port in a thread."""

    def __init__(self):
        agy_proxy.ensure_ca()
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(32)
        self.srv.settimeout(0.2)
        self.port = self.srv.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop:
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=agy_proxy.handle, args=(c,), daemon=True).start()

    def close(self):
        self._stop = True
        try:
            self.srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class TestCAAndContext(unittest.TestCase):
    def test_get_leaf_context_no_deadlock_and_valid_ca_bundle(self):
        # Run in an isolated child Python process so a deadlock never poisons
        # module-level LOCK for other tests in this process.
        code = (
            "import os, ssl, agy_proxy\n"
            "ctx = agy_proxy.get_leaf_context('daily-cloudcode-pa.googleapis.com')\n"
            "assert isinstance(ctx, ssl.SSLContext)\n"
            "if os.name != 'nt':\n"
            "    assert (os.stat(agy_proxy.CA_KEY).st_mode & 0o777) == 0o600\n"
            "else:\n"
            "    assert os.path.getsize(agy_proxy.CA_KEY) > 0\n"
            "bundle = os.path.join(agy_proxy.CA_DIR, 'ca-bundle.pem')\n"
            "assert os.path.exists(bundle), 'missing ca-bundle.pem'\n"
            "with open(agy_proxy.CA_CERT, 'rb') as f: ca = f.read().strip()\n"
            "with open(bundle, 'rb') as f: bun = f.read()\n"
            "assert ca in bun\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = os.path.dirname(os.path.abspath(__file__))
        try:
            proc = subprocess.run(
                [sys.executable, "-c", code],
                env=env,
                capture_output=True,
                text=True,
                timeout=6.0,
            )
        except subprocess.TimeoutExpired:
            self.fail("get_leaf_context deadlocked (timed out after 6s)")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_broken_ca_with_duplicate_basic_constraints_is_regenerated(self):
        openssl = agy_proxy._find_openssl()
        if not openssl:
            self.skipTest("openssl not found")
        code = (
            "import os, ssl, subprocess, agy_proxy\n"
            "os.makedirs(agy_proxy.CA_DIR, exist_ok=True)\n"
            "os.makedirs(agy_proxy.LEAF_DIR, exist_ok=True)\n"
            "with open(os.path.join(agy_proxy.LEAF_DIR, 'stale.pem'), 'w') as f: f.write('stale')\n"
            "# Generate a legacy broken CA (with -addext on top of default openssl.cnf v3_ca)\n"
            "subprocess.run([agy_proxy._find_openssl(), 'genrsa', '-out', agy_proxy.CA_KEY, '2048'], check=True)\n"
            "subprocess.run([\n"
            "    agy_proxy._find_openssl(), 'req', '-x509', '-new', '-nodes',\n"
            "    '-key', agy_proxy.CA_KEY, '-sha256', '-days', '30',\n"
            "    '-subj', '/CN=BrokenCA',\n"
            "    '-addext', 'basicConstraints=critical,CA:TRUE',\n"
            "    '-out', agy_proxy.CA_CERT,\n"
            "], check=True)\n"
            "agy_proxy.ensure_ca()\n"
            "assert agy_proxy._ca_cert_is_valid(agy_proxy._find_openssl(), {}), 'regenerated CA should pass verify'\n"
            "assert not os.path.exists(os.path.join(agy_proxy.LEAF_DIR, 'stale.pem'))\n"
            "ctx = agy_proxy.get_leaf_context('daily-cloudcode-pa.googleapis.com')\n"
            "assert isinstance(ctx, ssl.SSLContext)\n"
        )
        with tempfile.TemporaryDirectory(prefix="agy_ca_repair_") as td:
            env = dict(os.environ)
            env["AGY_PROXY_DIR"] = td
            env["PYTHONPATH"] = os.path.dirname(os.path.abspath(__file__))
            proc = subprocess.run(
                [sys.executable, "-c", code],
                env=env,
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


class TestProxyHandshakeAndFraming(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.orig_upstream_ctx = agy_proxy.UPSTREAM_CTX
        cls.orig_getaddrinfo = socket.getaddrinfo

        def _test_getaddrinfo(host, port, *args, **kwargs):
            if isinstance(host, str) and host.rstrip(".").lower() == "daily-cloudcode-pa.googleapis.com":
                return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", int(port)))]
            return cls.orig_getaddrinfo(host, port, *args, **kwargs)

        socket.getaddrinfo = _test_getaddrinfo
        agy_proxy.ensure_ca()
        test_u_ctx = ssl.create_default_context(cafile=agy_proxy.CA_CERT)
        test_u_ctx.set_alpn_protocols(["http/1.1"])
        agy_proxy.UPSTREAM_CTX = test_u_ctx
        cls.proxy = ProxyServerFixture()

    @classmethod
    def tearDownClass(cls):
        cls.proxy.close()
        agy_proxy.UPSTREAM_CTX = cls.orig_upstream_ctx
        socket.getaddrinfo = cls.orig_getaddrinfo

    def _connect_proxy(self):
        return socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5)

    def test_silent_client_close_returns_no_error_bytes(self):
        with self._connect_proxy() as s:
            s.shutdown(socket.SHUT_WR)
            data = _read_until_eof(s, timeout=2.0)
        self.assertEqual(data, b"")

    def test_malformed_and_unsupported_requests_return_http_errors(self):
        with self._connect_proxy() as s:
            s.sendall(b"GARBAGE\r\n\r\n")
            data = _read_until_eof(s, timeout=2.0)
        self.assertTrue(data.startswith(b"HTTP/1.1 400 "), f"got: {data!r}")

        with self._connect_proxy() as s:
            s.sendall(b"TRACE / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            data = _read_until_eof(s, timeout=2.0)
        self.assertTrue(data.startswith(b"HTTP/1.1 405 "), f"got: {data!r}")

    def test_health_endpoint_identifies_proxy(self):
        with self._connect_proxy() as s:
            s.sendall(b"GET /_agy_proxy_health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            data = _read_until_eof(s, timeout=2.0)
        self.assertTrue(data.startswith(b"HTTP/1.1 200 "), f"got: {data!r}")
        self.assertIn(b"X-Agy-Proxy: 1", data)

    def test_plain_http_proxy_forwarding(self):
        received = {}
        ready = threading.Event()

        def server():
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            received["port"] = srv.getsockname()[1]
            ready.set()
            conn, _ = srv.accept()
            head, _ = _recv_http_head(conn)
            received["head"] = head
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            conn.close()
            srv.close()

        t = threading.Thread(target=server, daemon=True)
        t.start()
        ready.wait(2)
        with self._connect_proxy() as s:
            req = (
                f"GET http://127.0.0.1:{received['port']}/ping?x=1 HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{received['port']}\r\n"
                "Proxy-Connection: keep-alive\r\n\r\n"
            ).encode()
            s.sendall(req)
            resp = _read_until_eof(s, timeout=3.0)
        t.join(2)
        self.assertIn(b"GET /ping?x=1 HTTP/1.1", received.get("head", b""))
        self.assertNotIn(b"Proxy-Connection", received.get("head", b""))
        self.assertTrue(resp.endswith(b"\r\n\r\nok"), f"got: {resp!r}")

    def test_plain_http_strips_proxy_authorization(self):
        received = {}
        ready = threading.Event()

        def server():
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            received["port"] = srv.getsockname()[1]
            ready.set()
            c, _ = srv.accept()
            head, _ = _recv_http_head(c)
            received["head"] = head
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            c.close()
            srv.close()

        t = threading.Thread(target=server, daemon=True)
        t.start()
        ready.wait(2)
        with self._connect_proxy() as s:
            s.sendall(
                f"GET http://127.0.0.1:{received['port']}/ HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{received['port']}\r\n"
                "Proxy-Authorization: Basic c2VjcmV0\r\n\r\n".encode()
            )
            _read_until_eof(s, timeout=2.0)
        t.join(2)
        self.assertNotIn(b"proxy-authorization", received.get("head", b"").lower())

    def test_connect_returns_502_when_upstream_unreachable(self):
        closed_port = _free_port()
        with self._connect_proxy() as s:
            s.sendall(
                f"CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{closed_port}\r\n\r\n".encode()
            )
            data = _read_until_eof(s, timeout=12.0 if sys.platform == "win32" else 5.0)
        self.assertTrue(
            data.startswith(b"HTTP/1.1 502 "),
            f"Expected 502 Bad Gateway before 200, got: {data!r}",
        )

    def _start_mock_target_tls(self, handler_fn):
        ctx = _gen_test_server_ctx("daily-cloudcode-pa.googleapis.com")
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    raw, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    tls = ctx.wrap_socket(raw, server_side=True)
                except Exception:
                    raw.close()
                    continue
                try:
                    handler_fn(tls)
                except (OSError, ssl.SSLError):
                    pass
                finally:
                    try:
                        tls.close()
                    except Exception:
                        pass

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        return port, stop, srv, t

    def _open_intercepted_tunnel(self, target_port, host="daily-cloudcode-pa.googleapis.com"):
        raw = self._connect_proxy()
        raw.settimeout(4.0)
        raw.sendall(
            f"CONNECT {host}:{target_port} HTTP/1.1\r\nHost: {host}:{target_port}\r\n\r\n".encode()
        )
        head, _ = _recv_http_head(raw, timeout=4.0)
        self.assertIn(b"200 ", head)
        cctx = ssl.create_default_context(cafile=agy_proxy.CA_CERT)
        return cctx.wrap_socket(raw, server_hostname="daily-cloudcode-pa.googleapis.com")

    def test_rewrite_chunked_request_and_gzip_chunked_response(self):
        captured = {}

        def upstream(tls):
            head, rest = _recv_http_head(tls)
            captured["head"] = head
            lines = {
                k.strip().lower(): v.strip()
                for ln in head.split(b"\r\n")[1:]
                for k, _, v in [ln.partition(b":")]
            }
            clen = int(lines[b"content-length"])
            body, _ = _read_exact(tls, rest, clen)
            captured["body"] = body
            payload = json.dumps({
                "currentTier": "standard-tier",
                "ineligibleTiers": [{"reasonCode": "UNSUPPORTED_LOCATION"}],
            }).encode()
            gz = gzip.compress(payload)
            chunk = f"{len(gz):x}\r\n".encode() + gz + b"\r\n0\r\n\r\n"
            tls.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b"Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk
            )

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        self.assertTrue(hasattr(agy_proxy, "INTERCEPT_PORTS"), "INTERCEPT_PORTS test hook missing")
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port, host="DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM") as tls_c:
                req_json = b'{"metadata":{"ideType":"ANTIGRAVITY"}}'
                chunked_req = f"{len(req_json):x}\r\n".encode() + req_json + b"\r\n0\r\n\r\n"
                tls_c.sendall(
                    b"POST /v1internal:loadCodeAssist HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                    b"Accept-Encoding: gzip\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n" + chunked_req
                )
                rhead, rrest = _recv_http_head(tls_c)
                self.assertIn(b"200 OK", rhead)
                hdrs = {
                    k.strip().lower(): v.strip()
                    for ln in rhead.split(b"\r\n")[1:]
                    for k, _, v in [ln.partition(b":")]
                }
                rbody, _ = _read_exact(tls_c, rrest, int(hdrs[b"content-length"]))
                obj = json.loads(gzip.decompress(rbody))
                self.assertEqual(obj, {"currentTier": "standard-tier"})
                self.assertEqual(captured["body"], req_json)
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_rewrite_skips_1xx_and_rejects_truncated_upstream_body(self):
        mode = {"step": 0}

        def upstream(tls):
            _recv_http_head(tls)
            if mode["step"] == 0:
                tls.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n")
                body = b'{"currentTier":"pro","ineligibleTiers":[{"x":1}]}'
                tls.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
                )
            elif mode["step"] == 1:
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{\"partial\"")
            else:
                tls.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        self.assertTrue(hasattr(agy_proxy, "INTERCEPT_PORTS"), "INTERCEPT_PORTS test hook missing")
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            mode["step"] = 0
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"POST /v1internal:loadCodeAssist HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\nContent-Length: 2\r\n\r\n{}"
                )
                rhead, rrest = _recv_http_head(tls_c)
                self.assertIn(b"200 OK", rhead)
                hdrs = {
                    k.strip().lower(): v.strip()
                    for ln in rhead.split(b"\r\n")[1:]
                    for k, _, v in [ln.partition(b":")]
                }
                rbody, _ = _read_exact(tls_c, rrest, int(hdrs[b"content-length"]))
                self.assertEqual(json.loads(rbody), {"currentTier": "pro"})

            mode["step"] = 1
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"POST /v1internal:loadCodeAssist HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\nContent-Length: 2\r\n\r\n{}"
                )
                rhead, _ = _recv_http_head(tls_c)
                self.assertTrue(rhead.startswith(b"HTTP/1.1 502 "), f"got: {rhead!r}")

            mode["step"] = 2
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"POST /v1internal:loadCodeAssist HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\nContent-Length: 2\r\n\r\n{}"
                )
                rhead, _ = _recv_http_head(tls_c)
                self.assertTrue(rhead.startswith(b"HTTP/1.1 204 "), f"got: {rhead!r}")
                self.assertNotIn(b"content-length:", rhead.lower())
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_passthrough_expect_100_continue_and_eof_framed_response(self):
        def upstream(tls):
            head, rest = _recv_http_head(tls)
            if b"Expect: 100-continue" in head:
                tls.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                body, _ = _read_exact(tls, rest, 13)
                resp = b"echo:" + body
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + resp)
            else:
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        self.assertTrue(hasattr(agy_proxy, "INTERCEPT_PORTS"), "INTERCEPT_PORTS test hook missing")
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.settimeout(3.0)
                tls_c.sendall(
                    b"POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                    b"Expect: 100-continue\r\n"
                    b"Content-Length: 13\r\n\r\n"
                )
                interim, _ = _recv_http_head(tls_c, timeout=2.0)
                self.assertTrue(interim.startswith(b"HTTP/1.1 100 "), f"got: {interim!r}")
                tls_c.sendall(b"hello=payload")
                t0 = time.monotonic()
                final = _read_until_eof(tls_c, timeout=3.0)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 2.0)
                self.assertTrue(final.endswith(b"\r\n\r\necho:hello=payload"), f"got: {final!r}")
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_rewrite_expect_100_continue_does_not_deadlock(self):
        def upstream(tls):
            head, rest = _recv_http_head(tls)
            self.assertIn(b"Expect: 100-continue", head)
            tls.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            lines = {
                k.strip().lower(): v.strip()
                for ln in head.split(b"\r\n")[1:]
                for k, _, v in [ln.partition(b":")]
            }
            body, _ = _read_exact(tls, rest, int(lines[b"content-length"]))
            self.assertEqual(body, b'{"hello":1}')
            resp = b'{"currentTier":"pro","ineligibleTiers":[1]}'
            tls.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp)}\r\n\r\n".encode() + resp
            )

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.settimeout(3.0)
                tls_c.sendall(
                    b"POST /v1internal:loadCodeAssist HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                    b"Expect: 100-continue\r\n"
                    b"Content-Length: 11\r\n\r\n"
                )
                interim, _ = _recv_http_head(tls_c, timeout=2.0)
                self.assertTrue(interim.startswith(b"HTTP/1.1 100 "), f"got: {interim!r}")
                tls_c.sendall(b'{"hello":1}')
                rhead, rrest = _recv_http_head(tls_c, timeout=2.0)
                self.assertIn(b"200 OK", rhead)
                hdrs = {
                    k.strip().lower(): v.strip()
                    for ln in rhead.split(b"\r\n")[1:]
                    for k, _, v in [ln.partition(b":")]
                }
                rbody, _ = _read_exact(tls_c, rrest, int(hdrs[b"content-length"]))
                self.assertEqual(json.loads(rbody), {"currentTier": "pro"})
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_passthrough_keepalive_reuses_upstream_without_180s_stall(self):
        # Upstream keeps its TLS socket open after sending Content-Length response
        # (does NOT close after response and does NOT echo Connection: close).
        conn_count = {"n": 0}

        def upstream(tls):
            conn_count["n"] += 1
            for expected_path, reply in ((b"/one", b"first"), (b"/two", b"second")):
                head, rest = _recv_http_head(tls, timeout=3.0)
                if not head:
                    return
                self.assertIn(expected_path, head)
                _read_exact(tls, rest, 4)
                tls.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(reply)}\r\n\r\n".encode() + reply
                )

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.settimeout(3.0)
                t0 = time.monotonic()
                tls_c.sendall(
                    b"POST /v1internal/one HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\nContent-Length: 4\r\n\r\nreq1"
                )
                h1, r1 = _recv_http_head(tls_c, timeout=2.0)
                self.assertIn(b"200 OK", h1)
                b1, _ = _read_exact(tls_c, r1, 5, timeout=2.0)
                self.assertEqual(b1, b"first")

                tls_c.sendall(
                    b"POST /v1internal/two HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\nContent-Length: 4\r\n\r\nreq2"
                )
                h2, r2 = _recv_http_head(tls_c, timeout=2.0)
                self.assertIn(b"200 OK", h2)
                b2, _ = _read_exact(tls_c, r2, 6, timeout=2.0)
                self.assertEqual(b2, b"second")
                self.assertLess(time.monotonic() - t0, 3.0)
                self.assertEqual(conn_count["n"], 1, "should reuse upstream TLS keep-alive")
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_passthrough_returns_400_on_malformed_client_chunk(self):
        def upstream(tls):
            _recv_http_head(tls)
            time.sleep(0.3)

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"POST /v1internal:streamGenerateContent HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\nZZZZ\r\n"
                )
                rhead, _ = _recv_http_head(tls_c, timeout=3.0)
                self.assertTrue(rhead.startswith(b"HTTP/1.1 400 "), f"got: {rhead!r}")
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_https_upstream_proxy_wraps_tls(self):
        seen = {}
        ready = threading.Event()
        stop = threading.Event()

        t_srv = socket.socket()
        t_srv.bind(("127.0.0.1", 0))
        t_srv.listen(4)
        t_port = t_srv.getsockname()[1]

        def target_server():
            t_srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    c, _ = t_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                d = c.recv(1024)
                c.sendall(b"tls-up:" + d)
                c.close()

        tt = threading.Thread(target=target_server, daemon=True)
        tt.start()

        ctx = _gen_test_server_ctx("localhost")
        u_srv = socket.socket()
        u_srv.bind(("127.0.0.1", 0))
        u_srv.listen(4)
        u_port = u_srv.getsockname()[1]

        def up_proxy():
            u_srv.settimeout(0.2)
            ready.set()
            while not stop.is_set():
                try:
                    raw, _ = u_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    c = ctx.wrap_socket(raw, server_side=True)
                except Exception as exc:
                    seen["tls_err"] = str(exc)
                    raw.close()
                    continue
                head, rest = _recv_http_head(c)
                seen["connect_head"] = head
                target = socket.create_connection(("127.0.0.1", t_port), timeout=2.0)
                c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    target.sendall(rest)
                else:
                    d = c.recv(4096)
                    if d:
                        target.sendall(d)
                while True:
                    out_d = target.recv(4096)
                    if not out_d:
                        break
                    c.sendall(out_d)
                c.close()
                target.close()

        ut = threading.Thread(target=up_proxy, daemon=True)
        ut.start()
        ready.wait(2)

        orig_up = agy_proxy.UPSTREAM_PROXY
        agy_proxy.UPSTREAM_PROXY = agy_proxy.parse_upstream(f"https://bob:pw@localhost:{u_port}")
        try:
            with self._connect_proxy() as s:
                s.sendall(
                    f"CONNECT 127.0.0.1:{t_port} HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\n\r\n".encode()
                )
                h, _ = _recv_http_head(s, timeout=3.0)
                self.assertIn(b"200 ", h)
                s.sendall(b"hi")
                s.shutdown(socket.SHUT_WR)
                out = _read_until_eof(s, timeout=3.0)
            self.assertEqual(out, b"tls-up:hi")
            self.assertIn(b"Proxy-Authorization: Basic ", seen.get("connect_head", b""))
        finally:
            agy_proxy.UPSTREAM_PROXY = orig_up
            stop.set()
            u_srv.close()
            t_srv.close()
            ut.join(2)
            tt.join(2)

    def test_https_upstream_proxy_intercepts_mitm_tls_in_tls(self):
        seen = []

        def target_tls(tls):
            head, rest = _recv_http_head(tls, timeout=3.0)
            if not head:
                return
            seen.append(head)
            if b"/v1internal:loadCodeAssist" in head:
                _read_exact(tls, rest, 2, timeout=2.0)
                body = json.dumps({"currentTier": "pro", "ineligibleTiers": ["x"]}).encode()
            else:
                req_b, _ = _read_exact(tls, rest, 2, timeout=2.0)
                body = b"echo:" + req_b
            tls.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )

        t_port, t_stop, t_srv, tt = self._start_mock_target_tls(target_tls)

        ctx = _gen_test_server_ctx("localhost")
        u_srv = socket.socket()
        u_srv.bind(("127.0.0.1", 0))
        u_srv.listen(8)
        u_port = u_srv.getsockname()[1]
        u_stop = threading.Event()
        u_ready = threading.Event()
        handlers = []

        def up_proxy():
            u_srv.settimeout(0.2)
            u_ready.set()
            while not u_stop.is_set():
                try:
                    raw, _ = u_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                def _serve(raw_conn):
                    c = None
                    target = None
                    try:
                        c = ctx.wrap_socket(raw_conn, server_side=True)
                        head, rest = _recv_http_head(c, timeout=2.0)
                        target = socket.create_connection(("127.0.0.1", t_port), timeout=2.0)
                        c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        if rest:
                            target.sendall(rest)
                        agy_proxy.pipe(c, target, idle_timeout=5.0)
                    except Exception:
                        pass
                    finally:
                        for s in (c, target, raw_conn):
                            if s is not None:
                                try:
                                    s.close()
                                except Exception:
                                    pass

                ht = threading.Thread(target=_serve, args=(raw,), daemon=True)
                handlers.append(ht)
                ht.start()

        ut = threading.Thread(target=up_proxy, daemon=True)
        ut.start()
        u_ready.wait(2)

        orig_up = agy_proxy.UPSTREAM_PROXY
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.UPSTREAM_PROXY = agy_proxy.parse_upstream(f"https://bob:pw@localhost:{u_port}")
        agy_proxy.INTERCEPT_PORTS = {443, t_port}
        try:
            with self._open_intercepted_tunnel(t_port) as tls_c:
                tls_c.sendall(
                    b"POST /v1internal:loadCodeAssist HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                    b"Accept-Encoding: identity\r\nContent-Length: 2\r\n\r\n{}"
                )
                rh, rr = _recv_http_head(tls_c, timeout=3.0)
                self.assertIn(b"200 OK", rh)
                rb = rr + _read_until_eof(tls_c, timeout=2.0)
                self.assertEqual(json.loads(rb), {"currentTier": "pro"})

            with self._open_intercepted_tunnel(t_port) as tls_c2:
                tls_c2.sendall(
                    b"POST /v1internal/echo HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                    b"Content-Length: 2\r\n\r\nhi"
                )
                rh2, rr2 = _recv_http_head(tls_c2, timeout=3.0)
                self.assertIn(b"200 OK", rh2)
                rb2 = rr2 + _read_until_eof(tls_c2, timeout=2.0)
                self.assertEqual(rb2, b"echo:hi")
        finally:
            agy_proxy.UPSTREAM_PROXY = orig_up
            agy_proxy.INTERCEPT_PORTS = orig_ports
            u_stop.set()
            u_srv.close()
            ut.join(2)
            for ht in handlers:
                ht.join(2)
            t_stop.set()
            t_srv.close()
            tt.join(2)

    def test_plain_http_rejects_self_loop_and_strips_userinfo_from_host(self):
        # 1. Self-loop on plain HTTP must return 502 (not connect to self).
        orig_lp = agy_proxy.LISTEN_PORT
        agy_proxy.LISTEN_PORT = self.proxy.port
        try:
            with self._connect_proxy() as s:
                s.sendall(
                    f"GET http://127.0.0.1:{self.proxy.port}/ HTTP/1.1\r\n\r\n".encode()
                )
                resp = _read_until_eof(s, timeout=2.0)
            self.assertTrue(resp.startswith(b"HTTP/1.1 502 "), f"got: {resp!r}")
        finally:
            agy_proxy.LISTEN_PORT = orig_lp

        # 2. Synthesized Host header must not include user:pass@
        received = {}
        ready = threading.Event()

        def server():
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            received["port"] = srv.getsockname()[1]
            ready.set()
            c, _ = srv.accept()
            head, _ = _recv_http_head(c)
            received["head"] = head
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            c.close()
            srv.close()

        t = threading.Thread(target=server, daemon=True)
        t.start()
        ready.wait(2)
        with self._connect_proxy() as s:
            s.sendall(
                f"GET http://user:secret@127.0.0.1:{received['port']}/x HTTP/1.1\r\n\r\n".encode()
            )
            _read_until_eof(s, timeout=2.0)
        t.join(2)
        self.assertNotIn(b"user:secret@", received.get("head", b""))
        self.assertIn(f"Host: 127.0.0.1:{received['port']}".encode(), received.get("head", b""))

    def test_passthrough_keepalive_multiple_requests(self):
        def upstream(tls):
            head, rest = _recv_http_head(tls)
            _read_exact(tls, rest, 4)
            if b"/first" in head:
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst")
            else:
                sse = b"data: {\"ok\":true}\n\n"
                chunk = f"{len(sse):x}\r\n".encode() + sse + b"\r\n0\r\n\r\n"
                tls.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n" + chunk
                )

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        self.assertTrue(hasattr(agy_proxy, "INTERCEPT_PORTS"))
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"POST /v1internal/first HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\nContent-Length: 4\r\n\r\nreq1"
                )
                h1, r1 = _recv_http_head(tls_c, timeout=2.0)
                self.assertIn(b"200 OK", h1)
                b1, _ = _read_exact(tls_c, r1, 5, timeout=2.0)
                self.assertEqual(b1, b"first")
                tls_c.sendall(
                    b"POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\nContent-Length: 4\r\n\r\nreq2"
                )
                h2, r2 = _recv_http_head(tls_c, timeout=2.0)
                self.assertIn(b"Transfer-Encoding: chunked", h2)
                # Read up to terminating 0\r\n\r\n chunk
                buf = bytearray(r2)
                while b"0\r\n\r\n" not in buf:
                    buf.extend(tls_c.recv(4096))
                self.assertIn(b'data: {"ok":true}', bytes(buf))
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_upstream_proxy_chaining(self):
        # Mock an upstream HTTP CONNECT proxy with Basic auth and verify agy_proxy
        # chains passthrough connections through it.
        seen = {}
        ready = threading.Event()
        stop = threading.Event()

        def target_server(srv):
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                d = c.recv(1024)
                c.sendall(b"echo:" + d)
                c.close()

        t_srv = socket.socket()
        t_srv.bind(("127.0.0.1", 0))
        t_srv.listen(4)
        t_port = t_srv.getsockname()[1]
        tt = threading.Thread(target=target_server, args=(t_srv,), daemon=True)
        tt.start()

        def up_proxy(srv):
            srv.settimeout(0.2)
            ready.set()
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                head, rest = _recv_http_head(c)
                seen["connect_head"] = head
                target = socket.create_connection(("127.0.0.1", t_port), timeout=2.0)
                c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    target.sendall(rest)
                else:
                    d = c.recv(4096)
                    if d:
                        target.sendall(d)
                while True:
                    out_d = target.recv(4096)
                    if not out_d:
                        break
                    c.sendall(out_d)
                c.close()
                target.close()

        u_srv = socket.socket()
        u_srv.bind(("127.0.0.1", 0))
        u_srv.listen(4)
        u_port = u_srv.getsockname()[1]
        ut = threading.Thread(target=up_proxy, args=(u_srv,), daemon=True)
        ut.start()
        ready.wait(2)

        self.assertTrue(hasattr(agy_proxy, "parse_upstream"), "parse_upstream missing")
        orig_up = agy_proxy.UPSTREAM_PROXY
        agy_proxy.UPSTREAM_PROXY = agy_proxy.parse_upstream(f"http://alice:s3cr3t@127.0.0.1:{u_port}")
        try:
            with self._connect_proxy() as s:
                s.sendall(
                    f"CONNECT 127.0.0.1:{t_port} HTTP/1.1\r\nHost: 127.0.0.1:{t_port}\r\n\r\n".encode()
                )
                h, _ = _recv_http_head(s, timeout=3.0)
                self.assertIn(b"200 ", h)
                s.sendall(b"hello")
                s.shutdown(socket.SHUT_WR)
                out = _read_until_eof(s, timeout=3.0)
            self.assertEqual(out, b"echo:hello")
            self.assertIn(b"Proxy-Authorization: Basic ", seen.get("connect_head", b""))
        finally:
            agy_proxy.UPSTREAM_PROXY = orig_up
            stop.set()
            u_srv.close()
            t_srv.close()
            ut.join(2)
            tt.join(2)

    def test_passthrough_trims_trailing_extra_bytes_and_closes_keepalive(self):
        def upstream(tls):
            _recv_http_head(tls, timeout=3.0)
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA_GARBAGE")
            time.sleep(0.5)

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"GET /v1internal/extra HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n\r\n"
                )
                got = _read_until_eof(tls_c, timeout=2.0)
            head, body = got.split(b"\r\n\r\n", 1)
            self.assertIn(b"200 OK", head)
            self.assertEqual(body, b"hello")
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_passthrough_handles_101_switching_protocols_bidirectionally(self):
        seen = {}

        def upstream(tls):
            head, _ = _recv_http_head(tls, timeout=3.0)
            seen["head"] = head
            tls.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            )
            tls.settimeout(2.0)
            seen["ws_in"] = tls.recv(64)
            tls.sendall(b"pong-ws")

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"GET /v1internal/ws HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                    b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                )
                rhead, _ = _recv_http_head(tls_c, timeout=2.0)
                self.assertIn(b"101 Switching Protocols", rhead)
                tls_c.sendall(b"ping-ws")
                ws_out = _read_until_eof(tls_c, timeout=2.0)
            seen_low = seen.get("head", b"").lower()
            self.assertIn(b"upgrade: websocket", seen_low)
            self.assertIn(b"connection: upgrade", seen_low)
            self.assertEqual(seen.get("ws_in"), b"ping-ws")
            self.assertEqual(ws_out, b"pong-ws")
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_passthrough_http10_keepalive_and_default_close(self):
        reqs = []

        def upstream(tls):
            h1, _ = _recv_http_head(tls, timeout=3.0)
            reqs.append(h1)
            tls.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
            # Intentionally hold upstream open to verify proxy closes HTTP/1.0 default-close.
            time.sleep(0.5)

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"GET /v1internal/http10a HTTP/1.0\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n\r\n"
                )
                t0 = time.monotonic()
                resp = _read_until_eof(tls_c, timeout=1.5)
                self.assertLess(time.monotonic() - t0, 1.0)
                self.assertTrue(resp.endswith(b"\r\n\r\nok"), resp)

            # Explicit HTTP/1.0 Connection: keep-alive must be preserved toward upstream.
            reqs2 = []

            def upstream2(tls):
                for _ in range(2):
                    h, _ = _recv_http_head(tls, timeout=2.0)
                    if not h:
                        break
                    reqs2.append(h)
                    tls.sendall(
                        b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok"
                    )

            port2, stop2, srv2, th2 = self._start_mock_target_tls(upstream2)
            agy_proxy.INTERCEPT_PORTS = {443, port, port2}
            try:
                with self._open_intercepted_tunnel(port2) as tls_c2:
                    for path in (b"/v1internal/k1", b"/v1internal/k2"):
                        tls_c2.sendall(
                            b"GET " + path + b" HTTP/1.0\r\n"
                            b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                            b"Connection: keep-alive\r\n\r\n"
                        )
                        rh, rr = _recv_http_head(tls_c2, timeout=2.0)
                        rb, _ = _read_exact(tls_c2, rr, 2, timeout=2.0)
                        self.assertIn(b"200 OK", rh)
                        self.assertEqual(rb, b"ok")
                self.assertEqual(len(reqs2), 2)
                self.assertIn(b"connection: keep-alive", reqs2[0].lower())
            finally:
                stop2.set()
                srv2.close()
                th2.join(2)
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_rewrite_expect_100_server_ignores_100_and_waits_for_body(self):
        def upstream(tls):
            head, rest = _recv_http_head(tls, timeout=3.0)
            self.assertIn(b"POST /v1internal:loadCodeAssist", head)
            # Server intentionally does NOT send 100 Continue; waits for client body.
            body, _ = _read_exact(tls, rest, 2, timeout=2.0)
            self.assertEqual(body, b"{}")
            payload = json.dumps({"currentTier": "pro", "ineligibleTiers": ["bad"]}).encode()
            tls.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\n\r\n".encode()
                + payload
            )

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"POST /v1internal:loadCodeAssist HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                    b"Expect: 100-continue\r\n"
                    b"Content-Length: 2\r\n\r\n"
                )
                time.sleep(0.15)
                tls_c.sendall(b"{}")
                rh, rr = _recv_http_head(tls_c, timeout=2.5)
                hdrs = {
                    k.strip().lower(): v.strip()
                    for ln in rh.split(b"\r\n")[1:]
                    for k, _, v in [ln.partition(b":")]
                }
                rb, _ = _read_exact(tls_c, rr, int(hdrs[b"content-length"]), timeout=2.0)
                self.assertEqual(json.loads(rb), {"currentTier": "pro"})
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_rewrite_get_without_body_does_not_add_content_length_zero(self):
        seen = {}

        def upstream(tls):
            head, _ = _recv_http_head(tls, timeout=3.0)
            seen["head"] = head
            payload = json.dumps({"currentTier": "free", "ineligibleTiers": ["x"]}).encode()
            tls.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\n\r\n".encode()
                + payload
            )

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"GET /v1internal:loadCodeAssist HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n\r\n"
                )
                rh, rr = _recv_http_head(tls_c, timeout=2.0)
                self.assertIn(b"200 OK", rh)
                _read_until_eof(tls_c, timeout=1.0)
            self.assertNotIn(b"content-length:", seen.get("head", b"").lower())
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_rewrite_oversized_chunked_body_returns_413(self):
        orig_max = agy_proxy.MAX_REWRITE_BODY
        agy_proxy.MAX_REWRITE_BODY = 64
        try:
            with self._open_intercepted_tunnel(443) as tls_c:
                big = b"a" * 100
                chunk = f"{len(big):x}\r\n".encode() + big + b"\r\n0\r\n\r\n"
                tls_c.sendall(
                    b"POST /v1internal:loadCodeAssist HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n" + chunk
                )
                resp = _read_until_eof(tls_c, timeout=2.0)
            self.assertTrue(resp.startswith(b"HTTP/1.1 413 "), f"got: {resp!r}")
        finally:
            agy_proxy.MAX_REWRITE_BODY = orig_max

    def test_passthrough_returns_502_on_malformed_upstream_response(self):
        def upstream(tls):
            _recv_http_head(tls, timeout=2.0)
            tls.sendall(b"GARBAGE_NOT_HTTP\r\n\r\n")
            time.sleep(0.2)

        port, stop, srv, th = self._start_mock_target_tls(upstream)
        orig_ports = agy_proxy.INTERCEPT_PORTS
        agy_proxy.INTERCEPT_PORTS = {443, port}
        try:
            with self._open_intercepted_tunnel(port) as tls_c:
                tls_c.sendall(
                    b"GET /v1internal/bad HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n\r\n"
                )
                resp = _read_until_eof(tls_c, timeout=2.0)
            self.assertTrue(resp.startswith(b"HTTP/1.1 502 "), f"got: {resp!r}")
        finally:
            agy_proxy.INTERCEPT_PORTS = orig_ports
            stop.set()
            srv.close()
            th.join(2)

    def test_passthrough_does_not_reuse_upstream_when_to_u_unsent(self):
        c_front, tls_c = socket.socketpair()
        u_back, u_raw = socket.socketpair()

        # Wrapper simulates an upstream socket that refuses body writes via BlockingIOError
        # after headers, while immediately sending an HTTP/1.1 403 Content-Length response.
        class _ThrottledSock:
            def __init__(self, inner):
                self._inner = inner
                self.sent_chunks = 0

            def fileno(self):
                return self._inner.fileno()

            def setblocking(self, flag):
                self._inner.setblocking(flag)

            def settimeout(self, t):
                self._inner.settimeout(t)

            def pending(self):
                return 0

            def recv(self, n):
                return self._inner.recv(n)

            def send(self, data):
                if self.sent_chunks >= 1:
                    raise ssl.SSLWantWriteError()
                self.sent_chunks += 1
                # Accept only first 16 bytes so remainder stays queued in to_u
                n = min(len(data), 16)
                return self._inner.send(data[:n])

        throttled_u = _ThrottledSock(u_raw)
        try:
            res = {}

            def run_pump():
                res["out"] = agy_proxy._tls_pump_passthrough(
                    tls_c, throttled_u, b"x" * 100, False, 100,
                    b"POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n",
                    "x", b"POST", False,
                )

            pt = threading.Thread(target=run_pump, daemon=True)
            pt.start()
            u_back.recv(16)
            u_back.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 5\r\n\r\nnopex")
            rh, rr = _recv_http_head(c_front, timeout=2.0)
            self.assertIn(b"403 Forbidden", rh)
            rb, _ = _read_exact(c_front, rr, 5, timeout=2.0)
            self.assertEqual(rb, b"nopex")
            pt.join(2)
            client_ka, upstream_reusable, _, _ = res["out"]
            self.assertFalse(
                upstream_reusable,
                "upstream socket with unsent to_u bytes must never be marked reusable",
            )
        finally:
            for s in (c_front, tls_c, u_back, u_raw):
                try:
                    s.close()
                except Exception:
                    pass


class TestPipeAndUtilities(unittest.TestCase):
    def test_pipe_does_not_abort_while_one_direction_is_actively_sending(self):
        orig_timeout = agy_proxy.PASSTHROUGH_IDLE_TIMEOUT
        agy_proxy.PASSTHROUGH_IDLE_TIMEOUT = 0.4
        try:
            c1, s1 = socket.socketpair()
            s2, c2 = socket.socketpair()
            s1.settimeout(0.4)
            s2.settimeout(0.4)
            t = threading.Thread(target=agy_proxy.pipe, args=(s1, s2), daemon=True)
            t.start()
            received = bytearray()

            def server_side():
                # Stream chunks for 0.8s (> 0.4s) while client c1 stays silent,
                # then verify c1 -> c2 is STILL alive afterwards.
                for i in range(5):
                    time.sleep(0.16)
                    c2.sendall(f"chunk{i}|".encode())
                c2.settimeout(2.0)
                ping = c2.recv(16)
                received.extend(b"|" + ping)
                c2.close()

            st = threading.Thread(target=server_side, daemon=True)
            st.start()
            c1.settimeout(2.5)
            got_client = bytearray()
            while len(got_client) < len(b"chunk0|chunk1|chunk2|chunk3|chunk4|"):
                d = c1.recv(4096)
                if not d:
                    break
                got_client.extend(d)
            # Now c1 sends AFTER 0.8s of silence; pipe must not have cut s1->s2!
            c1.sendall(b"pong")
            c1.close()
            st.join(2)
            t.join(2)
            s1.close()
            s2.close()
            self.assertEqual(bytes(got_client), b"chunk0|chunk1|chunk2|chunk3|chunk4|")
            self.assertEqual(bytes(received), b"|pong")
        finally:
            agy_proxy.PASSTHROUGH_IDLE_TIMEOUT = orig_timeout

    def test_bind_listener_falls_back_when_port_is_held(self):
        holder = socket.socket()
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        held_port = holder.getsockname()[1]
        try:
            srv, actual_port = agy_proxy.bind_listener(held_port)
            try:
                self.assertNotEqual(actual_port, held_port)
                self.assertTrue(1 <= actual_port <= 65535)
            finally:
                srv.close()
        finally:
            holder.close()

    def test_log_collapses_repeated_messages(self):
        log_path = agy_proxy.LOG
        if os.path.exists(log_path):
            os.remove(log_path)
        for _ in range(5):
            agy_proxy.log("repeated fault line")
        agy_proxy.log("distinct next line")
        with open(log_path) as f:
            lines = f.read().splitlines()
        self.assertEqual(len(lines), 3, f"expected 3 collapsed lines, got: {lines}")
        self.assertIn("repeated fault line", lines[0])
        self.assertIn("4", lines[1])
        self.assertIn("distinct next line", lines[2])

    def test_parse_upstream_supports_default_ports_paths_and_percent_encoding(self):
        u1 = agy_proxy.parse_upstream("http://proxy.example.com")
        self.assertEqual((u1.scheme, u1.host, u1.port, u1.auth), ("http", "proxy.example.com", 80, None))
        u2 = agy_proxy.parse_upstream("https://proxy.example.com/path?x=1")
        self.assertEqual((u2.scheme, u2.host, u2.port), ("https", "proxy.example.com", 443))
        u3 = agy_proxy.parse_upstream("http://user%40x:p%3Ass@proxy.example.com:8080/foo")
        self.assertEqual(u3.auth, "user@x:p:ss")
        self.assertEqual((u3.host, u3.port), ("proxy.example.com", 8080))

    def test_strict_http_framing_rejects_ambiguous_or_non_rfc_headers(self):
        with self.assertRaises(ValueError):
            agy_proxy.parse_framing(
                b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n"
            )
        with self.assertRaises(ValueError):
            agy_proxy.parse_framing(b"POST / HTTP/1.1\r\nContent-Length: +5\r\n")
        with self.assertRaises(ValueError):
            agy_proxy.parse_framing(b"POST / HTTP/1.1\r\nContent-Length: 1_0\r\n")
        with self.assertRaises(ValueError):
            agy_proxy.parse_framing(
                b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n", is_request=True
            )
        with self.assertRaises(ValueError):
            agy_proxy.parse_framing(
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n", is_request=True
            )
        chunked, clen = agy_proxy.parse_framing(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: notchunked\r\n"
        )
        self.assertFalse(chunked)
        self.assertIsNone(clen)

        fwd = agy_proxy._RequestBodyForwarder(b"0x4\r\nabcd\r\n0\r\n\r\n", True, None)
        out = fwd.step()
        self.assertTrue(fwd.error, "0x4 chunk size must be rejected per RFC 9112")
        self.assertEqual(out, b"", "invalid chunk size line must not be emitted")

        fwd2 = agy_proxy._RequestBodyForwarder(b"4\r\nabcdXX0\r\n\r\n", True, None)
        fwd2.step()
        self.assertTrue(fwd2.error, "missing CRLF after chunk payload must be rejected")

        rt = agy_proxy._ResponseStreamTracker(b"POST")
        rt.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcdXX0\r\n\r\n")
        self.assertTrue(rt.error, "response tracker must verify CRLF after chunk payload")

    def test_rewrite_without_gzip_accept_returns_plain_json(self):
        ctx = _gen_test_server_ctx("daily-cloudcode-pa.googleapis.com")
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    raw, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    tls = ctx.wrap_socket(raw, server_side=True)
                except Exception:
                    raw.close()
                    continue
                try:
                    _recv_http_head(tls)
                    payload = json.dumps({
                        "currentTier": "standard-tier",
                        "ineligibleTiers": [{"x": 1}],
                    }).encode()
                    gz = gzip.compress(payload)
                    tls.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        f"Content-Encoding: gzip\r\nContent-Length: {len(gz)}\r\n\r\n".encode()
                        + gz
                    )
                except (OSError, ssl.SSLError):
                    pass
                finally:
                    try:
                        tls.close()
                    except Exception:
                        pass

        t = threading.Thread(target=serve, daemon=True)
        t.start()

        proxy = ProxyServerFixture()
        orig_u = agy_proxy.UPSTREAM_CTX
        orig_ports = agy_proxy.INTERCEPT_PORTS
        orig_gai = socket.getaddrinfo
        agy_proxy.ensure_ca()
        test_u_ctx = ssl.create_default_context(cafile=agy_proxy.CA_CERT)
        test_u_ctx.set_alpn_protocols(["http/1.1"])
        agy_proxy.UPSTREAM_CTX = test_u_ctx
        agy_proxy.INTERCEPT_PORTS = {443, port}
        socket.getaddrinfo = lambda h, p, *a, **kw: (
            [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", int(p)))]
            if isinstance(h, str) and h.rstrip(".").lower() == "daily-cloudcode-pa.googleapis.com"
            else orig_gai(h, p, *a, **kw)
        )
        try:
            raw = socket.create_connection(("127.0.0.1", proxy.port), timeout=4.0)
            raw.sendall(
                f"CONNECT daily-cloudcode-pa.googleapis.com:{port} HTTP/1.1\r\n"
                f"Host: daily-cloudcode-pa.googleapis.com:{port}\r\n\r\n".encode()
            )
            h, _ = _recv_http_head(raw)
            self.assertIn(b"200 ", h)
            with ssl.create_default_context(cafile=agy_proxy.CA_CERT).wrap_socket(
                raw, server_hostname="daily-cloudcode-pa.googleapis.com"
            ) as c:
                c.sendall(
                    b"POST /v1internal:loadCodeAssist HTTP/1.1\r\n"
                    b"Host: daily-cloudcode-pa.googleapis.com\r\n"
                    b"Accept-Encoding: identity\r\nContent-Length: 2\r\n\r\n{}"
                )
                rh, rr = _recv_http_head(c)
                self.assertNotIn(b"content-encoding:", rh.lower())
                hdrs = {
                    k.strip().lower(): v.strip()
                    for ln in rh.split(b"\r\n")[1:]
                    for k, _, v in [ln.partition(b":")]
                }
                rb, _ = _read_exact(c, rr, int(hdrs[b"content-length"]))
                self.assertEqual(json.loads(rb), {"currentTier": "standard-tier"})
        finally:
            socket.getaddrinfo = orig_gai
            agy_proxy.INTERCEPT_PORTS = orig_ports
            agy_proxy.UPSTREAM_CTX = orig_u
            proxy.close()
            stop.set()
            srv.close()
            t.join(2)

    def test_rewrite_expect_100_with_pipelined_interim_rest(self):
        c2, u2 = socket.socketpair()
        u2.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
        u2.close()
        head_only = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"
        resp2 = agy_proxy.read_http_response(c2, req_method=b"POST", first=head_only + b"rest")
        c2.close()
        self.assertIsNotNone(resp2)
        self.assertEqual(resp2[1], b"rest")

    def test_tls_pump_and_pipe_survive_client_half_close_while_response_drains(self):
        # Verify _tls_pump_passthrough and pipe() deliver upstream responses even if
        # client half-closes its write side after sending the request.
        c_ctx = ssl.create_default_context(cafile=agy_proxy.CA_CERT)
        s_ctx = _gen_test_server_ctx("localhost")

        def make_tls_pair():
            a, b = socket.socketpair()
            out = {}
            th = threading.Thread(
                target=lambda: out.setdefault("srv", s_ctx.wrap_socket(a, server_side=True))
            )
            th.start()
            try:
                cli = c_ctx.wrap_socket(b, server_hostname="localhost")
            except Exception:
                b.close()
                th.join()
                if "srv" in out:
                    out["srv"].close()
                raise
            th.join()
            return cli, out["srv"]

        def half_close_tls_write(sock):
            sock.setblocking(False)
            try:
                sock._sslobj.shutdown()
            except ssl.SSLWantReadError:
                pass
            finally:
                sock.setblocking(True)

        c_front, tls_c = make_tls_pair()
        tls_u, u_back = make_tls_pair()
        try:
            res = {}
            pt = threading.Thread(
                target=lambda: res.setdefault(
                    "ret",
                    agy_proxy._tls_pump_passthrough(
                        tls_c, tls_u, b"", False, 0,
                        b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
                        "localhost", b"GET", False,
                    ),
                ),
                daemon=True,
            )
            pt.start()
            _recv_http_head(u_back)
            # Half-close client write side via TLS close_notify while keeping reads open.
            half_close_tls_write(c_front)
            time.sleep(0.03)
            u_back.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            u_back.close()
            rhead, rrest = _recv_http_head(c_front)
            c_front.settimeout(2.0)
            while len(rrest) < 5:
                chunk = c_front.recv(4096)
                if not chunk:
                    break
                rrest += chunk
            pt.join(2)
            self.assertIn(b"200 OK", rhead)
            self.assertEqual(rrest, b"hello")
        finally:
            for sock in (c_front, tls_c, tls_u, u_back):
                try:
                    sock.close()
                except Exception:
                    pass

        c2, s2 = make_tls_pair()
        b_srv, b_cli = socket.socketpair()
        try:
            pt2 = threading.Thread(target=agy_proxy.pipe, args=(s2, b_srv), daemon=True)
            pt2.start()
            # Half-close SSL client write side via close_notify BEFORE peer finishes sending.
            half_close_tls_write(c2)
            time.sleep(0.03)
            b_cli.sendall(b"payload-after-handshake")
            b_cli.close()
            c2.settimeout(2.0)
            expected = b"payload-after-handshake"
            got = bytearray()
            while len(got) < len(expected):
                chunk = c2.recv(4096)
                if not chunk:
                    break
                got.extend(chunk)
            c2.close()
            pt2.join(2)
            self.assertEqual(bytes(got), expected)
        finally:
            for sock in (c2, s2, b_srv, b_cli):
                try:
                    sock.close()
                except Exception:
                    pass

    def test_ensure_ca_rebuilds_bundle_when_system_ca_is_newer(self):
        agy_proxy.ensure_ca()
        orig_find = agy_proxy._find_system_ca_file
        d = tempfile.mkdtemp(prefix="agy_sysca_")
        try:
            fake_sys = os.path.join(d, "sys_ca.pem")
            with open(fake_sys, "wb") as f:
                f.write(b"# FAKE_UPDATED_SYS_CA\n")
            future = time.time() + 10
            os.utime(fake_sys, (future, future))
            agy_proxy._find_system_ca_file = lambda: fake_sys
            agy_proxy.ensure_ca()
            with open(agy_proxy.CA_BUNDLE, "rb") as f:
                data = f.read()
            self.assertIn(b"# FAKE_UPDATED_SYS_CA", data)
        finally:
            agy_proxy._find_system_ca_file = orig_find
            shutil.rmtree(d, ignore_errors=True)

    def test_cleanup_runtime_files_preserves_other_process_files(self):
        orig_port = agy_proxy.PORT_FILE
        orig_pid = agy_proxy.PID_FILE
        d = tempfile.mkdtemp(prefix="agy_rt_test_")
        try:
            agy_proxy.PORT_FILE = os.path.join(d, "proxy.port")
            agy_proxy.PID_FILE = os.path.join(d, "proxy.pid")
            with open(agy_proxy.PORT_FILE, "w") as f:
                f.write("8900\n")
            with open(agy_proxy.PID_FILE, "w") as f:
                f.write(str(os.getpid() + 99999) + "\n")
            agy_proxy._cleanup_runtime_files()
            self.assertTrue(os.path.exists(agy_proxy.PORT_FILE))
            self.assertTrue(os.path.exists(agy_proxy.PID_FILE))

            with open(agy_proxy.PID_FILE, "w") as f:
                f.write(f"{os.getpid()}\n")
            agy_proxy._cleanup_runtime_files()
            self.assertFalse(os.path.exists(agy_proxy.PORT_FILE))
            self.assertFalse(os.path.exists(agy_proxy.PID_FILE))
        finally:
            agy_proxy.PORT_FILE = orig_port
            agy_proxy.PID_FILE = orig_pid
            shutil.rmtree(d, ignore_errors=True)

    def test_upstream_proxy_self_loop_rejected(self):
        self.assertTrue(hasattr(agy_proxy, "validate_upstream_not_self"))
        up = agy_proxy.parse_upstream("http://127.0.0.1:8899")
        with self.assertRaises(ValueError):
            agy_proxy.validate_upstream_not_self(up, 8899)
        up_loc = agy_proxy.parse_upstream("http://localhost:8899")
        with self.assertRaises(ValueError):
            agy_proxy.validate_upstream_not_self(up_loc, 8899)
        agy_proxy.validate_upstream_not_self(up, 8900)

    def test_client_accepts_gzip_respects_q_zero_and_multiple_headers(self):
        h_q0 = b"POST / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip;q=0"
        self.assertFalse(agy_proxy._client_accepts_gzip(h_q0))
        h_br_q0 = b"POST / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br, gzip; q=0.0"
        self.assertFalse(agy_proxy._client_accepts_gzip(h_br_q0))
        h_multi = b"POST / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\nAccept-Encoding: gzip;q=0.5"
        self.assertTrue(agy_proxy._client_accepts_gzip(h_multi))
        self.assertTrue(agy_proxy._client_accepts_gzip(b"POST / HTTP/1.1\r\nAccept-Encoding: *"))
        self.assertFalse(agy_proxy._client_accepts_gzip(b"POST / HTTP/1.1\r\nAccept-Encoding: *, gzip;q=0"))
        self.assertFalse(agy_proxy._client_accepts_gzip(b"POST / HTTP/1.1\r\nAccept-Encoding: *;q=0"))

    def test_leaf_context_sets_http11_alpn_and_loopback_unspecified_ipv6_parsing(self):
        self.assertTrue(agy_proxy._is_loopback_target("0.0.0.0"))
        self.assertTrue(agy_proxy._is_loopback_target("::"))
        self.assertEqual(agy_proxy.parse_connect_target("::1", default_port=443), ("::1", 443))
        with self.assertRaises(ValueError):
            agy_proxy.parse_connect_target("::1", default_port=None)

        s_ctx = agy_proxy.get_leaf_context("daily-cloudcode-pa.googleapis.com")
        c_ctx = ssl.create_default_context(cafile=agy_proxy.CA_CERT)
        c_ctx.set_alpn_protocols(["h2", "http/1.1"])
        a, b = socket.socketpair()
        srv_err = {}

        def _srv_wrap():
            try:
                srv_err["s"] = s_ctx.wrap_socket(a, server_side=True)
            except Exception as exc:
                srv_err["err"] = exc

        th = threading.Thread(target=_srv_wrap, daemon=True)
        th.start()
        try:
            with c_ctx.wrap_socket(b, server_hostname="daily-cloudcode-pa.googleapis.com") as cli:
                th.join(2)
                self.assertNotIn("err", srv_err)
                self.assertEqual(cli.selected_alpn_protocol(), "http/1.1")
        finally:
            if "s" in srv_err:
                srv_err["s"].close()
            try:
                a.close()
                b.close()
            except Exception:
                pass

    def test_connect_addrs_interleaves_ipv6_before_ipv4_exhausts_budget(self):
        orig_gai = socket.getaddrinfo
        orig_socket = socket.socket
        attempted = []

        class _FakeSocket:
            def __init__(self, fam, stype, proto):
                self.fam = fam

            def settimeout(self, t):
                pass

            def connect(self, sa):
                attempted.append(self.fam)
                if self.fam == socket.AF_INET:
                    time.sleep(0.18)
                    raise TimeoutError("v4 timeout")
                # AF_INET6 succeeds immediately

            def close(self):
                pass

        socket.getaddrinfo = lambda h, p, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.1", p)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.2", p)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.3", p)),
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("::1", p, 0, 0)),
        ]
        socket.socket = _FakeSocket
        try:
            sock = agy_proxy.connect_addrs("example.com", 443, budget=0.45)
            self.assertIsNotNone(sock)
            self.assertEqual(attempted, [socket.AF_INET, socket.AF_INET6])
        finally:
            socket.getaddrinfo = orig_gai
            socket.socket = orig_socket

    def test_serve_forever_recovers_from_accept_oserror_and_drops_full_sem_before_thread(self):
        self.assertTrue(hasattr(agy_proxy, "serve_forever"))
        orig_sem = agy_proxy.CONN_SEM
        orig_thread = threading.Thread
        orig_handle = agy_proxy.handle
        spawned = []
        closed_sockets = []

        class _FakeConn:
            def close(self):
                closed_sockets.append(self)

        class _FakeSrv:
            def __init__(self):
                self.calls = 0

            def settimeout(self, _t):
                pass

            def accept(self):
                self.calls += 1
                if self.calls == 1:
                    raise OSError("EMFILE simulation")
                if self.calls == 2:
                    return _FakeConn(), ("127.0.0.1", 12345)
                stop.set()
                raise socket.timeout()

        stop = threading.Event()
        agy_proxy.CONN_SEM = threading.BoundedSemaphore(1)
        agy_proxy.CONN_SEM.acquire()  # full capacity
        threading.Thread = lambda *a, **kw: spawned.append(kw) or orig_thread(*a, **kw)
        try:
            agy_proxy.serve_forever(_FakeSrv(), stop_event=stop)
            self.assertEqual(len(closed_sockets), 1)
            self.assertEqual(len(spawned), 0, "should not spawn thread when CONN_SEM full")
        finally:
            threading.Thread = orig_thread
            agy_proxy.CONN_SEM = orig_sem
            agy_proxy.handle = orig_handle


@unittest.skipIf(sys.platform == "win32", "POSIX bash wrapper")
class TestAgyWrapper(unittest.TestCase):
    def test_agy_wrapper_sets_bundle_and_runs_real_binary(self):
        home = tempfile.mkdtemp(prefix="agy_wrap_test_")
        try:
            bin_dir = os.path.join(home, ".local", "bin")
            proxy_dir = os.path.join(home, ".config", "agy-proxy")
            os.makedirs(bin_dir, exist_ok=True)
            os.makedirs(proxy_dir, exist_ok=True)
            shutil.copy2(
                os.path.join(os.path.dirname(__file__), "agy_proxy.py"),
                os.path.join(proxy_dir, "agy_proxy.py"),
            )
            real_bin = os.path.join(bin_dir, "agy.real")
            with open(real_bin, "w") as f:
                f.write(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "print(json.dumps({\n"
                    "  'argv0': sys.argv[0],\n"
                    "  'args': sys.argv[1:],\n"
                    "  'https_proxy': os.environ.get('HTTPS_PROXY'),\n"
                    "  'https_proxy_lower': os.environ.get('https_proxy'),\n"
                    "  'http_proxy': os.environ.get('HTTP_PROXY'),\n"
                    "  'http_proxy_lower': os.environ.get('http_proxy'),\n"
                    "  'ssl_cert_file': os.environ.get('SSL_CERT_FILE'),\n"
                    "  'node_extra': os.environ.get('NODE_EXTRA_CA_CERTS'),\n"
                    "  'cert_exists': os.path.exists(os.environ.get('SSL_CERT_FILE', '')),\n"
                    "}))\n"
                )
            os.chmod(real_bin, 0o755)
            # Pre-populate a stale .start.lock belonging to a dead PID to verify instant recovery.
            stale_lock = os.path.join(proxy_dir, ".start.lock")
            os.makedirs(stale_lock, exist_ok=True)
            with open(os.path.join(stale_lock, "pid"), "w") as lf:
                lf.write("999999\n")
            wrapper = os.path.join(os.path.dirname(__file__), "agy")
            test_port = _free_port()
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": home,
                "AGY_PROXY_PORT": str(test_port),
                "https_proxy": "http://127.0.0.1:19999",
            }
            t0 = time.monotonic()
            proc = subprocess.run(
                [wrapper, "-p", "hello"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            elapsed = time.monotonic() - t0
            try:
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertLess(elapsed, 2.0, "stale lock should recover without 2s spin")
                out = json.loads(proc.stdout.strip())
                self.assertEqual(out["args"], ["-p", "hello"])
                self.assertEqual(out["https_proxy"], f"http://127.0.0.1:{test_port}")
                self.assertEqual(out["https_proxy_lower"], f"http://127.0.0.1:{test_port}")
                self.assertEqual(out["http_proxy_lower"], f"http://127.0.0.1:{test_port}")
                self.assertTrue(out["cert_exists"])
                self.assertTrue(out["ssl_cert_file"].endswith("ca-bundle.pem"))
                self.assertTrue(out["node_extra"].endswith("ca.pem"))
            finally:
                subprocess.run(["pkill", "-f", os.path.join(proxy_dir, "agy_proxy.py")], capture_output=True)
        finally:
            shutil.rmtree(home, ignore_errors=True)

    def test_agy_wrapper_handles_occupied_default_port_via_fallback(self):
        home = tempfile.mkdtemp(prefix="agy_fallback_test_")
        holder = socket.socket()
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        busy_port = holder.getsockname()[1]
        try:
            bin_dir = os.path.join(home, ".local", "bin")
            proxy_dir = os.path.join(home, ".config", "agy-proxy")
            os.makedirs(bin_dir, exist_ok=True)
            os.makedirs(proxy_dir, exist_ok=True)
            shutil.copy2(
                os.path.join(os.path.dirname(__file__), "agy_proxy.py"),
                os.path.join(proxy_dir, "agy_proxy.py"),
            )
            real_bin = os.path.join(bin_dir, "agy.real")
            with open(real_bin, "w") as f:
                f.write(
                    "#!/usr/bin/env python3\n"
                    "import os; print(os.environ['HTTPS_PROXY'])\n"
                )
            os.chmod(real_bin, 0o755)
            wrapper = os.path.join(os.path.dirname(__file__), "agy")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": home,
                "AGY_PROXY_PORT": str(busy_port),
            }
            proc = subprocess.run(
                [wrapper],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            proxy_url = proc.stdout.strip()
            self.assertTrue(proxy_url.startswith("http://127.0.0.1:"))
            self.assertNotEqual(proxy_url, f"http://127.0.0.1:{busy_port}")
        finally:
            subprocess.run(["pkill", "-f", os.path.join(home, ".config", "agy-proxy", "agy_proxy.py")], capture_output=True)
            holder.close()
            shutil.rmtree(home, ignore_errors=True)

    def test_agy_wrapper_explicit_port_ignores_other_port_file(self):
        home = tempfile.mkdtemp(prefix="agy_portpref_test_")
        proxy_dir = os.path.join(home, ".config", "agy-proxy")
        bin_dir = os.path.join(home, ".local", "bin")
        os.makedirs(proxy_dir, exist_ok=True)
        os.makedirs(bin_dir, exist_ok=True)
        other_srv = None
        try:
            shutil.copy2(
                os.path.join(os.path.dirname(__file__), "agy_proxy.py"),
                os.path.join(proxy_dir, "agy_proxy.py"),
            )
            # Simulate an already-running proxy on port A recorded in proxy.port
            other_srv = ProxyServerFixture()
            with open(os.path.join(proxy_dir, "proxy.port"), "w") as f:
                f.write(f"{other_srv.port}\n")

            real_bin = os.path.join(bin_dir, "agy.real")
            with open(real_bin, "w") as f:
                f.write("#!/usr/bin/env python3\nimport os; print(os.environ['HTTPS_PROXY'])\n")
            os.chmod(real_bin, 0o755)
            explicit_port = _free_port()
            wrapper = os.path.join(os.path.dirname(__file__), "agy")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": home,
                "AGY_PROXY_PORT": str(explicit_port),
            }
            proc = subprocess.run(
                [wrapper], env=env, capture_output=True, text=True, timeout=15
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), f"http://127.0.0.1:{explicit_port}")
        finally:
            if other_srv is not None:
                other_srv.close()
            subprocess.run(["pkill", "-f", os.path.join(proxy_dir, "agy_proxy.py")], capture_output=True)
            shutil.rmtree(home, ignore_errors=True)

    def test_agy_wrapper_fails_fast_when_real_binary_missing(self):
        home = tempfile.mkdtemp(prefix="agy_missing_test_")
        try:
            wrapper = os.path.join(os.path.dirname(__file__), "agy")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": home,
                "AGY_PROXY_PORT": str(_free_port()),
            }
            t0 = time.monotonic()
            proc = subprocess.run(
                [wrapper, "--version"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            elapsed = time.monotonic() - t0
            self.assertNotEqual(proc.returncode, 0)
            self.assertLess(elapsed, 2.0, "wrapper should fail fast before starting proxy")
            self.assertIn("agy.real", proc.stderr)
        finally:
            subprocess.run(["pkill", "-f", os.path.join(home, ".config", "agy-proxy", "agy_proxy.py")], capture_output=True)
            shutil.rmtree(home, ignore_errors=True)

    def test_agy_wrapper_concurrent_waiter_explicit_port_ignores_other_port_file(self):
        home = tempfile.mkdtemp(prefix="agy_waiter_portpref_")
        proxy_dir = os.path.join(home, ".config", "agy-proxy")
        bin_dir = os.path.join(home, ".local", "bin")
        os.makedirs(proxy_dir, exist_ok=True)
        os.makedirs(bin_dir, exist_ok=True)
        other_srv = None
        target_srv = None
        lock_proc = None
        try:
            shutil.copy2(
                os.path.join(os.path.dirname(__file__), "agy_proxy.py"),
                os.path.join(proxy_dir, "agy_proxy.py"),
            )
            other_srv = ProxyServerFixture()
            with open(os.path.join(proxy_dir, "proxy.port"), "w") as f:
                f.write(f"{other_srv.port}\n")
            os.makedirs(os.path.join(proxy_dir, "ca"), exist_ok=True)
            shutil.copy2(agy_proxy.CA_CERT, os.path.join(proxy_dir, "ca", "ca.pem"))
            shutil.copy2(agy_proxy.CA_BUNDLE, os.path.join(proxy_dir, "ca", "ca-bundle.pem"))

            real_bin = os.path.join(bin_dir, "agy.real")
            with open(real_bin, "w") as f:
                f.write("#!/usr/bin/env python3\nimport os; print(os.environ['HTTPS_PROXY'])\n")
            os.chmod(real_bin, 0o755)

            explicit_port = _free_port()
            # Hold .start.lock for ~2.6s with a live PID so `agy` gets got_lock=0
            # and enters wait_for_proxy, while target proxy comes up right after.
            lock_dir = os.path.join(proxy_dir, ".start.lock")
            os.makedirs(lock_dir, exist_ok=True)
            lock_proc = subprocess.Popen(["sleep", "3.1"])
            with open(os.path.join(lock_dir, "pid"), "w") as lf:
                lf.write(f"{lock_proc.pid}\n")

            started_holder = {}
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": home,
                "AGY_PROXY_PORT": str(explicit_port),
            }

            def start_target_later():
                time.sleep(2.9)
                started_holder["proc"] = subprocess.Popen(
                    [
                        sys.executable,
                        os.path.join(proxy_dir, "agy_proxy.py"),
                        "--port",
                        str(explicit_port),
                        "--strict-port",
                    ],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )

            st = threading.Thread(target=start_target_later, daemon=True)
            st.start()
            wrapper = os.path.join(os.path.dirname(__file__), "agy")
            proc = subprocess.run(
                [wrapper], env=env, capture_output=True, text=True, timeout=15
            )
            st.join(3)
            target_srv = started_holder.get("proc")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), f"http://127.0.0.1:{explicit_port}")
        finally:
            if lock_proc is not None:
                lock_proc.terminate()
                lock_proc.wait()
            if target_srv is not None:
                target_srv.terminate()
                target_srv.wait()
            if other_srv is not None:
                other_srv.close()
            subprocess.run(["pkill", "-f", os.path.join(proxy_dir, "agy_proxy.py")], capture_output=True)
            shutil.rmtree(home, ignore_errors=True)

    def test_agy_wrapper_chains_schemeless_https_proxy(self):
        home = tempfile.mkdtemp(prefix="agy_chain_schemeless_")
        t_srv = socket.socket()
        t_srv.bind(("127.0.0.1", 0))
        t_srv.listen(4)
        u_port = t_srv.getsockname()[1]
        # Accept probe connection quietly so maybe_chain_upstream succeeds
        stop = threading.Event()

        def sink():
            t_srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    c, _ = t_srv.accept()
                    c.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        st = threading.Thread(target=sink, daemon=True)
        st.start()
        try:
            proxy_dir = os.path.join(home, ".config", "agy-proxy")
            bin_dir = os.path.join(home, ".local", "bin")
            os.makedirs(proxy_dir, exist_ok=True)
            os.makedirs(bin_dir, exist_ok=True)
            shutil.copy2(
                os.path.join(os.path.dirname(__file__), "agy_proxy.py"),
                os.path.join(proxy_dir, "agy_proxy.py"),
            )
            real_bin = os.path.join(bin_dir, "agy.real")
            with open(real_bin, "w") as f:
                f.write("#!/usr/bin/env python3\nimport os; print(os.environ['HTTPS_PROXY'])\n")
            os.chmod(real_bin, 0o755)
            test_port = _free_port()
            wrapper = os.path.join(os.path.dirname(__file__), "agy")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": home,
                "AGY_PROXY_PORT": str(test_port),
                "https_proxy": f"127.0.0.1:{u_port}",
            }
            proc = subprocess.run([wrapper], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(os.path.join(proxy_dir, "proxy.log"), encoding="utf-8") as lf:
                log_text = lf.read()
            self.assertIn(f"upstream=http://127.0.0.1:{u_port}", log_text)
        finally:
            stop.set()
            t_srv.close()
            st.join(2)
            subprocess.run(["pkill", "-f", os.path.join(home, ".config", "agy-proxy", "agy_proxy.py")], capture_output=True)
            shutil.rmtree(home, ignore_errors=True)

    def test_agy_wrapper_waiter_detects_fallback_updated_while_lock_held(self):
        home = tempfile.mkdtemp(prefix="agy_waiter_fallback_race_")
        proxy_dir = os.path.join(home, ".config", "agy-proxy")
        bin_dir = os.path.join(home, ".local", "bin")
        os.makedirs(proxy_dir, exist_ok=True)
        os.makedirs(bin_dir, exist_ok=True)
        holder = socket.socket()
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        busy_port = holder.getsockname()[1]
        fallback_srv = None
        lock_proc = None
        try:
            shutil.copy2(
                os.path.join(os.path.dirname(__file__), "agy_proxy.py"),
                os.path.join(proxy_dir, "agy_proxy.py"),
            )
            agy_proxy.ensure_ca()
            os.makedirs(os.path.join(proxy_dir, "ca"), exist_ok=True)
            shutil.copy2(agy_proxy.CA_CERT, os.path.join(proxy_dir, "ca", "ca.pem"))
            shutil.copy2(agy_proxy.CA_BUNDLE, os.path.join(proxy_dir, "ca", "ca-bundle.pem"))
            # Simulate lock holder ALREADY having spawned fallback_srv and written proxy.port
            # before the concurrent waiter even ran PREV_PF_SIG.
            fallback_srv = ProxyServerFixture()
            with open(os.path.join(proxy_dir, "proxy.port"), "w") as f:
                f.write(f"{fallback_srv.port}\n")
            lock_dir = os.path.join(proxy_dir, ".start.lock")
            os.makedirs(lock_dir, exist_ok=True)
            lock_proc = subprocess.Popen(["sleep", "3.2"])
            with open(os.path.join(lock_dir, "pid"), "w") as lf:
                lf.write(f"{lock_proc.pid}\n")
            with open(os.path.join(lock_dir, "prev_pf_sig"), "w") as pf:
                pf.write("\n")

            real_bin = os.path.join(bin_dir, "agy.real")
            with open(real_bin, "w") as f:
                f.write("#!/usr/bin/env python3\nimport os; print(os.environ['HTTPS_PROXY'])\n")
            os.chmod(real_bin, 0o755)
            wrapper = os.path.join(os.path.dirname(__file__), "agy")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": home,
                "AGY_PROXY_PORT": str(busy_port),
            }
            proc = subprocess.run([wrapper], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), f"http://127.0.0.1:{fallback_srv.port}")
        finally:
            if lock_proc is not None:
                lock_proc.terminate()
                lock_proc.wait()
            if fallback_srv is not None:
                fallback_srv.close()
            holder.close()
            shutil.rmtree(home, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
