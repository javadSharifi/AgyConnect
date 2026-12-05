#!/usr/bin/env python3
"""
Version metadata and GitHub release/tag update checker for AgyConnect.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

VERSION = "1.2.4"

# Set this to "owner/repo" once published on GitHub (or set AGY_GITHUB_REPO,
# or clone via git so `origin` remote is detected automatically).
DEFAULT_GITHUB_REPO = "javadSharifi/AgyConnect"

_CACHE_TTL_SEC = 6 * 3600
_GITHUB_REPO_RE = re.compile(
    r"(?:github\.com[:/])([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


def parse_version(tag):
    """Parse a version tag like 'v1.2.3' into a comparable integer tuple."""
    raw = (tag or "").strip().lstrip("vV")
    core = raw.split("+", 1)[0].split("-", 1)[0]
    nums = [int(p) for p in re.findall(r"\d+", core)]
    return tuple(nums) if nums else (0,)


def is_newer(latest, current=VERSION):
    """Return True if `latest` represents a strictly newer version than `current`."""
    a = parse_version(latest)
    b = parse_version(current)
    max_len = max(len(a), len(b))
    a_pad = a + (0,) * (max_len - len(a))
    b_pad = b + (0,) * (max_len - len(b))
    return a_pad > b_pad


def _default_kit_dir(pdir=None):
    env_dir = (os.environ.get("AGY_KIT_DIR") or "").strip()
    if env_dir and os.path.isdir(env_dir):
        return env_dir
    here = os.path.dirname(os.path.abspath(__file__))
    parent = os.path.dirname(here)
    if os.path.isfile(os.path.join(parent, "core", "agy_proxy.py")):
        return parent
    seen = []
    for base in (pdir, here):
        if base and base not in seen:
            seen.append(base)
            kit_file = os.path.join(base, "kit_dir.txt")
            if os.path.isfile(kit_file):
                try:
                    with open(kit_file, "r", encoding="utf-8") as fh:
                        saved = fh.read().strip()
                    if saved and os.path.isdir(saved):
                        return saved
                except OSError:
                    pass
    if os.path.isfile(os.path.join(here, "agy_proxy.py")):
        return here
    return parent if os.path.isdir(parent) else here


def detect_github_repo(kit_dir=None, pdir=None):
    """Resolve GitHub 'owner/repo' from env, default constant, or git remote."""
    env_repo = (os.environ.get("AGY_GITHUB_REPO") or "").strip()
    if env_repo:
        return env_repo.strip("/")
    if DEFAULT_GITHUB_REPO:
        return DEFAULT_GITHUB_REPO.strip("/")

    target = kit_dir or _default_kit_dir(pdir=pdir)
    if not os.path.isdir(os.path.join(target, ".git")):
        return ""
    try:
        res = subprocess.run(
            ["git", "-C", target, "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if res.returncode == 0:
            m = _GITHUB_REPO_RE.search((res.stdout or "").strip())
            if m:
                return m.group(1)
    except Exception:
        pass
    return ""


def build_update_command(kit_dir=None, release_url=""):
    """Return a copy-pasteable update instruction for the current platform."""
    target = kit_dir or _default_kit_dir()
    is_git = os.path.isdir(os.path.join(target, ".git"))
    if is_git:
        if sys.platform == "win32":
            return f'cd /d "{target}" && git pull && Start-Windows.bat'
        if sys.platform == "darwin":
            return f'cd "{target}" && git pull && bash core/install.sh --no-launch'
        return f'cd "{target}" && git pull && bash Start-Linux.sh'
    if release_url:
        return f"Download latest release from {release_url} and re-run Start-Mac.command / Start-Windows.bat / Start-Linux.sh"
    return "Download the latest AgyConnect release from GitHub and re-run the starter script."


def _http_get_bytes(url, headers, timeout, proxy_url=None, max_bytes=None):
    try:
        import agy_checker
        st, _, _, body, _ = agy_checker.proxy_http_request(
            proxy_url,
            "GET",
            url,
            headers=headers,
            timeout=timeout,
            max_redirects=8,
            max_bytes=max_bytes,
        )
        if st >= 400:
            raise urllib.error.HTTPError(url, st, f"HTTP {st}", {}, None)
        return body
    except ImportError:
        req = urllib.request.Request(url, headers=headers)
        if proxy_url:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
            )
            with opener.open(req, timeout=timeout) as resp:
                return resp.read()
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()


def _fetch_json(url, timeout=2.5, proxy_url=None):
    body = _http_get_bytes(
        url,
        headers={
            "User-Agent": f"AgyConnect/{VERSION}",
            "Accept": "application/vnd.github+json",
        },
        timeout=timeout,
        proxy_url=proxy_url,
        max_bytes=2 * 1024 * 1024,
    )
    return json.loads(body.decode("utf-8", errors="replace"))


def _fetch_latest_from_github(repo, timeout=2.5, proxy_url=None):
    rel_url = f"https://api.github.com/repos/{repo}/releases/latest"
    try:
        data = _fetch_json(rel_url, timeout=timeout, proxy_url=proxy_url)
        tag = (data.get("tag_name") or data.get("name") or "").strip()
        html_url = (data.get("html_url") or f"https://github.com/{repo}/releases").strip()
        if tag:
            return tag, html_url
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise

    tags_url = f"https://api.github.com/repos/{repo}/tags?per_page=1"
    tags = _fetch_json(tags_url, timeout=timeout, proxy_url=proxy_url)
    if isinstance(tags, list) and tags:
        tag = (tags[0].get("name") or "").strip()
        if tag:
            return tag, f"https://github.com/{repo}/releases/tag/{tag}"
    return "", f"https://github.com/{repo}/releases"


def check_for_updates(pdir=None, repo=None, proxy_url=None, timeout=2.5, force=False, kit_dir=None):
    """Check GitHub for a newer AgyConnect version, using a 6h cache unless force=True."""
    resolved_repo = (repo or detect_github_repo(kit_dir=kit_dir, pdir=pdir)).strip("/")
    base = {
        "status": "unconfigured",
        "current": VERSION,
        "latest": "",
        "repo": resolved_repo,
        "release_url": f"https://github.com/{resolved_repo}/releases" if resolved_repo else "",
        "update_cmd": "",
        "update_available": False,
        "error": "",
    }
    if not resolved_repo:
        return base

    cache_path = os.path.join(pdir, "update_check.json") if pdir else None
    now = time.time()
    if cache_path and not force and os.path.isfile(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as fh:
                cached = json.load(fh)
            if (
                cached.get("repo") == resolved_repo
                and cached.get("current") == VERSION
                and (now - float(cached.get("checked_at", 0))) < _CACHE_TTL_SEC
            ):
                return cached
        except Exception:
            pass

    try:
        latest_tag, release_url = _fetch_latest_from_github(
            resolved_repo, timeout=timeout, proxy_url=proxy_url
        )
        latest_clean = latest_tag.lstrip("vV") if latest_tag else ""
        avail = bool(latest_clean and is_newer(latest_clean, VERSION))
        result = {
            "status": "update_available" if avail else "up_to_date",
            "current": VERSION,
            "latest": latest_clean,
            "repo": resolved_repo,
            "release_url": release_url,
            "update_cmd": build_update_command(kit_dir=kit_dir, release_url=release_url) if avail else "",
            "update_available": avail,
            "error": "",
            "checked_at": now,
        }
        if cache_path:
            try:
                os.makedirs(os.path.dirname(cache_path), exist_ok=True)
                with open(cache_path, "w", encoding="utf-8") as fh:
                    json.dump(result, fh, indent=2)
            except Exception:
                pass
        return result
    except Exception as exc:
        base["status"] = "error"
        base["error"] = str(exc)
        return base


_PRESERVE_ON_UPDATE = {"configs.txt", "healthy_configs.txt"}


def _download_bytes(url, timeout=25.0, proxy_url=None):
    return _http_get_bytes(
        url,
        headers={"User-Agent": f"AgyConnect/{VERSION}"},
        timeout=timeout,
        proxy_url=proxy_url,
        max_bytes=None,
    )


def _safe_extract_zip(zf, extract_dir):
    dest_abs = os.path.abspath(extract_dir)
    for member in zf.infolist():
        target = os.path.abspath(os.path.join(dest_abs, member.filename))
        if not (target == dest_abs or target.startswith(dest_abs + os.sep)):
            raise ValueError(f"Unsafe path in update archive: {member.filename!r}")
    zf.extractall(dest_abs)


def _read_version_from_file(version_py_path):
    try:
        with open(version_py_path, "r", encoding="utf-8") as fh:
            m = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']', fh.read(), re.MULTILINE)
            if m:
                return m.group(1).strip()
    except Exception:
        pass
    return VERSION


def _normalize_batch_crlf(path):
    """Keep .bat/.cmd files CRLF so cmd.exe parses them correctly.

    A batch file with LF-only line endings is fragile and can make cmd.exe
    resume in the middle of a command (``'et' is not recognized``,
    ``'NEQ' is not recognized``, ...). The kit files are ASCII-only, but we
    normalize the line endings again after every self-update so a package
    built on Linux/macOS can never break the Windows installer.
    """
    try:
        if not path.lower().endswith((".bat", ".cmd", ".ps1")):
            return
        with open(path, "rb") as fh:
            data = fh.read()
        data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").replace(b"\n", b"\r\n")
        with open(path, "wb") as fh:
            fh.write(data)
    except Exception:
        pass


def _sync_core_to_pdir(kit_core_dir, pdir):
    if not pdir or not os.path.isdir(pdir):
        return
    if os.path.abspath(kit_core_dir) == os.path.abspath(pdir):
        return
    for name in os.listdir(kit_core_dir):
        src = os.path.join(kit_core_dir, name)
        if os.path.isfile(src):
            if name.endswith(".py") or name in ("agy", "agy.cmd"):
                dst = os.path.join(pdir, name)
                shutil.copy2(src, dst)
                _normalize_batch_crlf(dst)
        elif name == "vendor" and os.path.isdir(src):
            dst_vendor = os.path.join(pdir, "vendor")
            if os.path.isdir(dst_vendor):
                shutil.rmtree(dst_vendor, ignore_errors=True)
            shutil.copytree(
                src,
                dst_vendor,
                ignore=lambda _d, names: [n for n in names if n == "__pycache__" or n.endswith((".pyc", ".pyo"))],
            )


def apply_update(pdir=None, repo=None, proxy_url=None, kit_dir=None, tag="", timeout=60.0):
    """Download and apply the latest AgyConnect update via git pull or GitHub ZIP archive."""
    target = kit_dir or _default_kit_dir(pdir=pdir)
    resolved_repo = (repo or detect_github_repo(kit_dir=target, pdir=pdir)).strip("/")
    if not resolved_repo:
        return {
            "ok": False,
            "method": "none",
            "new_version": VERSION,
            "message": "GitHub repository is not configured.",
        }

    method = ""
    git_err = ""
    if os.path.isdir(os.path.join(target, ".git")):
        cmd = ["git", "-C", target]
        if proxy_url:
            cmd.extend(["-c", f"http.proxy={proxy_url}", "-c", f"https.proxy={proxy_url}"])
        cmd.extend(["pull", "--ff-only"])
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if res.returncode == 0:
                method = "git"
            else:
                git_err = (res.stderr or res.stdout or "").strip()
        except Exception as exc:
            git_err = str(exc)

    if not method:
        urls = []
        clean_tag = (tag or "").strip()
        if clean_tag:
            t_v = clean_tag if clean_tag.startswith(("v", "V")) else f"v{clean_tag}"
            urls.append(f"https://github.com/{resolved_repo}/archive/refs/tags/{t_v}.zip")
            if t_v != clean_tag:
                urls.append(f"https://github.com/{resolved_repo}/archive/refs/tags/{clean_tag}.zip")
        urls.append(f"https://github.com/{resolved_repo}/archive/refs/heads/main.zip")

        zip_bytes = None
        last_exc = None
        for u in urls:
            try:
                zip_bytes = _download_bytes(u, timeout=timeout, proxy_url=proxy_url)
                if zip_bytes:
                    break
            except Exception as exc:
                last_exc = exc
        if not zip_bytes:
            detail = str(last_exc or git_err or "download failed")
            return {
                "ok": False,
                "method": "zip",
                "new_version": VERSION,
                "message": f"Update download failed: {detail}",
            }

        with tempfile.TemporaryDirectory() as td:
            zip_path = os.path.join(td, "update.zip")
            with open(zip_path, "wb") as fh:
                fh.write(zip_bytes)
            extract_dir = os.path.join(td, "ext")
            with zipfile.ZipFile(zip_path, "r") as zf:
                _safe_extract_zip(zf, extract_dir)
            entries = [os.path.join(extract_dir, e) for e in os.listdir(extract_dir)]
            roots = [e for e in entries if os.path.isdir(e)]
            src_root = roots[0] if len(roots) == 1 else extract_dir

            for root, dirs, files in os.walk(src_root):
                dirs[:] = [d for d in dirs if d != ".git"]
                rel = os.path.relpath(root, src_root)
                dst_dir = target if rel == "." else os.path.join(target, rel)
                os.makedirs(dst_dir, exist_ok=True)
                for fname in files:
                    if rel == "." and fname in _PRESERVE_ON_UPDATE and os.path.exists(os.path.join(dst_dir, fname)):
                        continue
                    src_file = os.path.join(root, fname)
                    dst_file = os.path.join(dst_dir, fname)
                    shutil.copy2(src_file, dst_file)
                    if fname.lower().endswith((".bat", ".cmd", ".ps1")):
                        _normalize_batch_crlf(dst_file)
                    elif os.name != "nt" and (
                        fname.endswith((".sh", ".command"))
                        or (rel == "core" and (fname.endswith(".py") or fname == "agy"))
                    ):
                        try:
                            os.chmod(dst_file, os.stat(dst_file).st_mode | 0o111)
                        except Exception:
                            pass
        method = "zip"

    _sync_core_to_pdir(os.path.join(target, "core"), pdir)

    if pdir:
        cache_path = os.path.join(pdir, "update_check.json")
        try:
            if os.path.isfile(cache_path):
                os.remove(cache_path)
        except Exception:
            pass

    new_ver = _read_version_from_file(os.path.join(target, "core", "agy_version.py"))
    return {
        "ok": True,
        "method": method,
        "new_version": new_ver,
        "message": f"Updated AgyConnect to v{new_ver} via {method}.",
    }
