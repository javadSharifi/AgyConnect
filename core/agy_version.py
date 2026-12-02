#!/usr/bin/env python3
"""
Version metadata and GitHub release/tag update checker for AgyConnect.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

VERSION = "1.0.0"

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


def _default_kit_dir():
    env_dir = (os.environ.get("AGY_KIT_DIR") or "").strip()
    if env_dir and os.path.isdir(env_dir):
        return env_dir
    here = os.path.dirname(os.path.abspath(__file__))
    parent = os.path.dirname(here)
    return parent if os.path.isdir(parent) else here


def detect_github_repo(kit_dir=None):
    """Resolve GitHub 'owner/repo' from env, default constant, or git remote."""
    env_repo = (os.environ.get("AGY_GITHUB_REPO") or "").strip()
    if env_repo:
        return env_repo.strip("/")
    if DEFAULT_GITHUB_REPO:
        return DEFAULT_GITHUB_REPO.strip("/")

    target = kit_dir or _default_kit_dir()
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


def _fetch_json(url, timeout=2.5, proxy_url=None):
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"AgyConnect/{VERSION}",
            "Accept": "application/vnd.github+json",
        },
    )
    if proxy_url:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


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
    resolved_repo = (repo or detect_github_repo(kit_dir=kit_dir)).strip("/")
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
