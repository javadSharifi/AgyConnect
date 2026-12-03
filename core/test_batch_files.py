"""Regression guard for Windows ``.bat`` / ``.cmd`` files.

Why this test exists
--------------------
``cmd.exe`` parses a batch file while it runs and remembers the file offset
in *bytes*.  When a ``.bat``/``.cmd`` file combines all three of these:

1. LF-only line endings (a file saved on Linux/macOS or unpacked from an
   archive that lost the CRLF),
2. ``chcp 65001`` (UTF-8 code page), and
3. non-ASCII bytes (for example Persian text),

then ``cmd.exe`` seeks to the wrong offset on the next line and resumes in
the middle of a command.  The user sees confusing errors such as::

    'et' is not recognized as an internal or external command
    'NEQ' is not recognized as an internal or external command
    'cho' is not recognized as an internal or external command

The fix that makes the starters work no matter how the project is downloaded
is to keep every ``.bat``/``.cmd`` file **ASCII-only** *and* **CRLF**.
Localized (Persian) messages must live in ``install.ps1`` or a Python file,
never inside a batch file.

Run directly::

    python -m unittest core.test_batch_files -v

or together with the rest of the suite::

    python -m unittest discover -s core -p "test_*.py" -v
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Folders that never contain shipped batch files.
SKIP_DIRS = {"vendor", "__pycache__", ".git"}


def _batch_files() -> list[pathlib.Path]:
    """Return every shipped ``.bat`` / ``.cmd`` file in the project."""
    found: list[pathlib.Path] = []
    for pattern in ("*.bat", "*.cmd"):
        for path in ROOT.rglob(pattern):
            if not path.is_file():
                continue
            if any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
                continue
            found.append(path)
    return sorted(found)


@unittest.skipUnless(_batch_files(), "no batch files in this tree")
class BatchFilePortabilityTests(unittest.TestCase):
    def test_batch_files_are_ascii_only(self):
        """Non-ASCII text in a .bat triggers the cmd.exe offset bug."""
        for path in _batch_files():
            with self.subTest(path=str(path.relative_to(ROOT))):
                data = path.read_bytes()
                bad = sorted({byte for byte in data if byte > 0x7F})
                self.assertFalse(
                    bad,
                    (
                        "{0} contains non-ASCII bytes {1}. Keep .bat/.cmd files "
                        "ASCII-only and move localized text into install.ps1 "
                        "or a .py file."
                    ).format(
                        path.relative_to(ROOT),
                        ", ".join("0x{:02X}".format(b) for b in bad[:8]),
                    ),
                )

    def test_batch_files_use_crlf(self):
        """LF-only batch files are fragile; force CRLF everywhere."""
        for path in _batch_files():
            with self.subTest(path=str(path.relative_to(ROOT))):
                data = path.read_bytes()
                self.assertNotIn(
                    b"\n",
                    data.replace(b"\r\n", b""),
                    "{0} has LF-only line endings; convert it to CRLF.".format(
                        path.relative_to(ROOT)
                    ),
                )

    def test_batch_files_have_no_bom(self):
        """A UTF-8 BOM makes cmd.exe choke on the very first command."""
        for path in _batch_files():
            with self.subTest(path=str(path.relative_to(ROOT))):
                data = path.read_bytes()
                self.assertFalse(
                    data.startswith(b"\xef\xbb\xbf"),
                    "{0} starts with a UTF-8 BOM; save it as UTF-8 without BOM.".format(
                        path.relative_to(ROOT)
                    ),
                )

    def test_batch_files_are_not_empty(self):
        for path in _batch_files():
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertTrue(path.read_bytes().strip(), "{0} is empty.".format(path))

    def test_ps1_files_use_crlf(self):
        ps1_files = sorted(
            p for p in ROOT.rglob("*.ps1")
            if p.is_file() and not any(part in SKIP_DIRS for part in p.relative_to(ROOT).parts)
        )
        for path in ps1_files:
            with self.subTest(path=str(path.relative_to(ROOT))):
                data = path.read_bytes()
                self.assertNotIn(b"\n", data.replace(b"\r\n", b""))


@unittest.skipUnless(sys.platform == "win32", "Windows-only agy.cmd test")
class AgyCmdWrapperTests(unittest.TestCase):
    def test_agy_cmd_ensures_proxy_and_sets_env_before_real_binary(self):
        cmd_path = ROOT / "core" / "agy.cmd"
        self.assertTrue(cmd_path.is_file())
        with tempfile.TemporaryDirectory(prefix="agy_cmd_test_") as td:
            env = dict(os.environ)
            env["AGY_PROXY_DIR"] = td
            env["AGY_REAL"] = sys.executable
            # Start a tiny fake healthy proxy + CA so agy.cmd --ensure-proxy reuses it directly
            import http.server
            import threading

            class _H(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.send_header("X-Agy-Proxy", "1")
                    self.end_headers()
                    self.wfile.write(b"ok")

                def log_message(self, *args):
                    pass

            srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                os.makedirs(os.path.join(td, "ca"), exist_ok=True)
                with open(os.path.join(td, "ca", "ca.pem"), "w", encoding="utf-8") as fh:
                    fh.write("DUMMY-CA\n")
                with open(os.path.join(td, "ca", "ca-bundle.pem"), "w", encoding="utf-8") as fh:
                    fh.write("DUMMY-BUNDLE\n")
                with open(os.path.join(td, "proxy.port"), "w", encoding="utf-8") as fh:
                    fh.write(f"{port}\n")
                env["AGY_PROXY_PORT"] = str(port)
                script = (
                    "import os, sys; "
                    "print('HTTP=' + os.environ.get('HTTP_PROXY', '')); "
                    "print('BUNDLE=' + os.environ.get('SSL_CERT_FILE', '')); "
                    "print('NODE_CA=' + os.environ.get('NODE_EXTRA_CA_CERTS', '')); "
                    "print('ARGS=' + ','.join(sys.argv[1:]))"
                )
                proc = subprocess.run(
                    ["cmd", "/c", str(cmd_path), "-c", script, "hello", "world"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                self.assertIn(f"HTTP=http://127.0.0.1:{port}", proc.stdout)
                self.assertIn("ca-bundle.pem", proc.stdout)
                self.assertIn("ca.pem", proc.stdout)
                self.assertIn("ARGS=hello,world", proc.stdout)
            finally:
                srv.shutdown()
                srv.server_close()
