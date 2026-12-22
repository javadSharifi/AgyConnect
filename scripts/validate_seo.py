#!/usr/bin/env python3
"""AgyConnect docs SEO validator v3 (stdlib only).

Usage: python3 scripts/validate_seo.py [docs_dir] [--final]
  docs_dir  default: docs
  --final   require built site.css, no Tailwind CDN, and absolute CSS path on 404.html
Exit code 0 = all checks pass (warnings allowed), 1 = failures found.
"""
import html
from html.parser import HTMLParser
import json
import os
import re
import sys
from urllib.parse import urlparse

BASE = "https://javadsharifi.github.io/AgyConnect/"
LANG_PAGES = ["index.html", "fa.html", "ru.html", "zh.html", "tr.html", "ar.html"]
RTL_PAGES = {"fa.html", "ar.html"}
EXPECTED_HREFLANG = {
    "en": BASE,
    "fa": BASE + "fa.html",
    "ru": BASE + "ru.html",
    "zh-CN": BASE + "zh.html",
    "tr": BASE + "tr.html",
    "ar": BASE + "ar.html",
    "x-default": BASE,
}
WORD_MINIMUMS = {
    "fa.html": 450,
    "ru.html": 450,
    "zh.html": 450,
    "tr.html": 450,
    "ar.html": 450,
    "clean-ip-checker.html": 350,
    "gemini-api-proxy.html": 350,
    "account-switcher.html": 350,
}
SKIP_CANONICAL = {"404.html"}
LEAK_PATTERNS = [
    r"پیام کامیت",
    r"commit message",
    r"فهرست لینک با همین متن",
    r"فهرست \(هر مورد:",
    r"<p[^>]*>\s*---\s*</p>",
]
CJK = re.compile(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]")


def read(path):
    with open(path, encoding="utf-8", errors="ignore") as f:
        return f.read()


class _VisibleTextParser(HTMLParser):
    _SKIP_TAGS = {"script", "style"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._main_depth = 0
        self.seen_main = False
        self._all_parts = []
        self._main_parts = []

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP_TAGS:
            self._skip_depth += 1
        elif tag == "main":
            self._main_depth += 1
            self.seen_main = True
        self._append(" ")

    def handle_endtag(self, tag):
        if tag in self._SKIP_TAGS and self._skip_depth:
            self._skip_depth -= 1
        elif tag == "main" and self._main_depth:
            self._main_depth -= 1
        self._append(" ")

    def handle_data(self, data):
        if not self._skip_depth:
            self._append(data)

    def _append(self, text):
        self._all_parts.append(text)
        if self._main_depth:
            self._main_parts.append(text)

    def text(self):
        parts = self._main_parts if self.seen_main else self._all_parts
        return "".join(parts)


_SCRIPT_URL_RE = re.compile(r"(?:https?:)?//[^\s'\"`<>()\\]+", re.I)


class _UrlAttrParser(HTMLParser):
    _URL_ATTRS = {"src", "href", "data-src"}
    _EXEC_SCRIPT_TYPES = {
        "",
        "module",
        "text/javascript",
        "application/javascript",
        "text/ecmascript",
        "application/ecmascript",
    }

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.urls = []
        self._in_exec_script = False

    def _collect_url_attrs(self, attrs):
        for name, value in attrs:
            if name in self._URL_ATTRS and value:
                self.urls.append(value)

    def handle_starttag(self, tag, attrs):
        self._collect_url_attrs(attrs)
        if tag == "script":
            attr_map = {name: (value or "") for name, value in attrs}
            script_type = attr_map.get("type", "").split(";", 1)[0].strip().lower()
            self._in_exec_script = script_type in self._EXEC_SCRIPT_TYPES

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_exec_script = False

    def handle_startendtag(self, tag, attrs):
        self._collect_url_attrs(attrs)

    def handle_data(self, data):
        if self._in_exec_script:
            for match in _SCRIPT_URL_RE.findall(data):
                self.urls.append(match.rstrip(";,"))


def _is_tailwind_cdn_url(raw_url):
    url = raw_url.strip()
    if url.startswith("//"):
        url = "https:" + url
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    return host == "cdn.tailwindcss.com" or host.endswith(".cdn.tailwindcss.com")


def references_tailwind_cdn(src):
    parser = _UrlAttrParser()
    parser.feed(src)
    parser.close()
    return any(_is_tailwind_cdn_url(url) for url in parser.urls)


def body_word_count(src):
    parser = _VisibleTextParser()
    parser.feed(src)
    parser.close()
    text = parser.text()
    cjk_chars = CJK.findall(text)
    non_cjk = CJK.sub(" ", text)
    return len(non_cjk.split()) + len(cjk_chars)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    final = "--final" in sys.argv
    docs = args[0] if args else "docs"
    failures, warnings = [], []

    def fail(msg):
        failures.append(msg)

    files = sorted(f for f in os.listdir(docs) if f.endswith(".html"))
    sources = {f: read(os.path.join(docs, f)) for f in files}
    titles = {}
    descriptions = {}

    # 1. Reciprocal hreflang set on the 6 language pages
    for f in LANG_PAGES:
        if f not in sources:
            fail(f"{f}: missing language page")
            continue
        found = dict(re.findall(r'hreflang="([^"]+)"\s+href="([^"]+)"', sources[f]))
        if found != EXPECTED_HREFLANG:
            fail(f"{f}: hreflang set mismatch: {found}")

    # 2. Per-page checks: canonical, robots, title, description, H1, RTL, leaks
    for f, src in sources.items():
        if f.startswith("google"):
            continue

        # Canonical / 404 noindex
        m = re.search(r'<link[^>]+rel="canonical"[^>]+href="([^"]+)"', src)
        if f in SKIP_CANONICAL:
            if m:
                fail(f"{f}: 404 page must not have a canonical")
            if 'name="robots" content="noindex' not in src:
                fail(f"{f}: 404 page missing noindex robots meta")
        else:
            expected = BASE if f == "index.html" else BASE + f
            if not m:
                fail(f"{f}: missing canonical")
            elif m.group(1) != expected:
                fail(f"{f}: canonical {m.group(1)} != {expected}")

        # Title uniqueness
        tm = re.search(r"<title>(.*?)</title>", src, flags=re.I | re.S)
        if not tm or not tm.group(1).strip():
            fail(f"{f}: missing <title>")
        else:
            t = html.unescape(tm.group(1).strip())
            if t in titles:
                fail(f"{f}: duplicate title with {titles[t]}: {t}")
            titles[t] = f
            if len(t) > 70:
                warnings.append(f"{f}: long title ({len(t)} chars): {t}")

        # Meta description
        dm = re.search(r'<meta[^>]+name="description"[^>]+content="([^"]+)"', src)
        if not dm:
            fail(f"{f}: missing meta description")
        else:
            d = html.unescape(dm.group(1).strip())
            if d in descriptions:
                fail(f"{f}: duplicate meta description with {descriptions[d]}")
            descriptions[d] = f

        # Exactly one H1
        h1_count = len(re.findall(r"<h1\b", src, flags=re.I))
        if h1_count != 1:
            fail(f"{f}: expected 1 <h1>, found {h1_count}")

        # RTL check
        if f in RTL_PAGES and 'dir="rtl"' not in src:
            fail(f"{f}: missing dir=\"rtl\"")

        # Prompt / commit leak check
        for pat in LEAK_PATTERNS:
            if re.search(pat, src):
                fail(f"{f}: leaked template text matched /{pat}/")

    # 3. Word-count minimums (main content)
    for f, minimum in WORD_MINIMUMS.items():
        if f not in sources:
            fail(f"{f}: missing (word-count check)")
            continue
        count = body_word_count(sources[f])
        print(f"words {f}: {count} (min {minimum})")
        if count <= minimum:
            fail(f"{f}: {count} words, need > {minimum}")

    # 4. Sitemap contents
    sitemap_path = os.path.join(docs, "sitemap.xml")
    if not os.path.exists(sitemap_path):
        fail("sitemap.xml missing")
    else:
        sm = read(sitemap_path)
        for f in files:
            if f in SKIP_CANONICAL or f.startswith("google"):
                continue
            expected_url = BASE if f == "index.html" else BASE + f
            if f"<loc>{expected_url}</loc>" not in sm:
                fail(f"sitemap.xml: missing {expected_url}")
        if "llms.txt" in sm or "llms-full.txt" in sm:
            fail("sitemap.xml: llms.txt must not be in sitemap")

    # 5. JSON-LD parses
    for f, src in sources.items():
        for block in re.findall(r'application/ld\+json[^>]*>(.*?)</script>', src, re.I | re.S):
            try:
                json.loads(block)
            except json.JSONDecodeError as e:
                fail(f"{f}: invalid JSON-LD: {e}")

    # 6. Internal .html links resolve (ignore external .html links)
    for f, src in sources.items():
        for href in re.findall(r'href="([^"]+\.html)(?:#[^"]*)?"', src):
            if href.startswith(("http://", "https://")):
                if not href.startswith(BASE):
                    continue
                rel = href[len(BASE):]
            else:
                rel = href.lstrip("/")
                if rel.startswith("AgyConnect/"):
                    rel = rel[len("AgyConnect/"):]
            if not os.path.exists(os.path.join(docs, rel)):
                fail(f"{f}: broken internal link -> {href}")

    # 7. Local OG image: file exists and every og:image uses it
    og_local = BASE + "assets/social-preview.png"
    if not os.path.exists(os.path.join(docs, "assets", "social-preview.png")):
        fail("docs/assets/social-preview.png missing (copy from assets/social-preview.png)")
    for f, src in sources.items():
        for og in re.findall(r'property="og:image" content="([^"]+)"', src):
            if og != og_local:
                fail(f"{f}: og:image is not the local URL: {og}")
        for tw in re.findall(r'name="twitter:image" content="([^"]+)"', src):
            if tw != og_local:
                fail(f"{f}: twitter:image is not the local URL: {tw}")

    # 8. Tailwind CDN & built CSS check
    cdn = [f for f, src in sources.items() if references_tailwind_cdn(src)]
    if cdn:
        msg = f"cdn.tailwindcss.com still referenced in {len(cdn)} pages: {', '.join(cdn)}"
        (fail if final else warnings.append)(msg)
    if final:
        css_path = os.path.join(docs, "assets", "site.css")
        if not os.path.exists(css_path):
            fail("docs/assets/site.css missing in --final mode")
        if "404.html" in sources and "/AgyConnect/assets/site.css" not in sources["404.html"]:
            fail("404.html must reference /AgyConnect/assets/site.css (absolute path)")
        for f, src in sources.items():
            if f.startswith("google"):
                continue
            expected_css = "/AgyConnect/assets/site.css" if f == "404.html" else "assets/site.css"
            if f'href="{expected_css}"' not in src:
                fail(f"{f}: missing stylesheet link href=\"{expected_css}\" in --final mode")

    for w in warnings:
        print("WARN:", w)
    for f_ in failures:
        print("FAIL:", f_)
    print(f"\n{len(failures)} failure(s), {len(warnings)} warning(s), "
          f"{len(files)} html files checked in {docs}/")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

