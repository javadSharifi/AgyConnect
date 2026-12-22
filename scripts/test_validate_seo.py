#!/usr/bin/env python3
"""Unit tests for scripts/validate_seo.py (stdlib only)."""
import unittest

import validate_seo


class TestBodyWordCount(unittest.TestCase):
    def test_skips_script_and_style(self):
        html_src = "<main><p>hello world</p><script>var x = 1 2 3;</script><p>again</p></main>"
        self.assertEqual(validate_seo.body_word_count(html_src), 3)

    def test_skips_malformed_script_end_tags(self):
        self.assertEqual(
            validate_seo.body_word_count("<main><p>hello</p><SCRIPT>bad stuff</script ><p>world</p></main>"),
            2,
        )
        self.assertEqual(
            validate_seo.body_word_count("<main><p>hello</p><script>bad stuff</script foo='bar'><p>world</p></main>"),
            2,
        )

    def test_skips_style_and_comments_and_separates_tags(self):
        html_src = "<main><span>foo</span><span>bar</span><style>.a{color:red}</style><!-- secret --></main>"
        self.assertEqual(validate_seo.body_word_count(html_src), 2)

    def test_fallback_entities_and_cjk(self):
        self.assertEqual(validate_seo.body_word_count("<p>one two three</p><script>skip me</script>"), 3)
        self.assertEqual(validate_seo.body_word_count("<main><p>A&amp;B</p></main>"), 1)
        self.assertEqual(validate_seo.body_word_count("<main><p>中文测试</p></main>"), 4)


class TestReferencesTailwindCDN(unittest.TestCase):
    def test_detects_attribute_urls(self):
        self.assertTrue(validate_seo.references_tailwind_cdn('<script src="https://cdn.tailwindcss.com"></script>'))
        self.assertTrue(validate_seo.references_tailwind_cdn('<script src="https://cdn.tailwindcss.com/3.4.17"></script>'))
        self.assertTrue(validate_seo.references_tailwind_cdn('<script src="//cdn.tailwindcss.com"></script>'))
        self.assertTrue(validate_seo.references_tailwind_cdn('<script src="https://sub.cdn.tailwindcss.com/foo.js"></script>'))
        self.assertTrue(validate_seo.references_tailwind_cdn('<link href="http://CDN.TAILWINDCSS.COM/x.css" rel="stylesheet">'))

    def test_rejects_spoofed_hosts_and_prose(self):
        self.assertFalse(validate_seo.references_tailwind_cdn('<script src="https://example.com/cdn.tailwindcss.com"></script>'))
        self.assertFalse(validate_seo.references_tailwind_cdn('<script src="https://evil-cdn.tailwindcss.com/x.js"></script>'))
        self.assertFalse(validate_seo.references_tailwind_cdn('<script src="https://cdn.tailwindcss.com.evil.com/x.js"></script>'))
        self.assertFalse(validate_seo.references_tailwind_cdn('<script src="https://cdn.tailwindcss.com@other.example/loader.js"></script>'))
        self.assertFalse(validate_seo.references_tailwind_cdn("<p>We replaced cdn.tailwindcss.com with static CSS.</p>"))

    def test_handles_malformed_urls(self):
        self.assertFalse(validate_seo.references_tailwind_cdn('<a href="https://[broken/">bad</a>'))
        self.assertFalse(validate_seo.references_tailwind_cdn('<a href="http://[::1]:badport/">bad port</a>'))
        self.assertTrue(
            validate_seo.references_tailwind_cdn(
                '<a href="https://[broken/">bad</a><script src="https://cdn.tailwindcss.com"></script>'
            )
        )

    def test_inline_script_loaders_and_userinfo(self):
        loader = (
            "<script>const s = document.createElement('script'); "
            "s.src = 'https://cdn.tailwindcss.com'; document.head.appendChild(s);</script>"
        )
        self.assertTrue(validate_seo.references_tailwind_cdn(loader))
        self.assertTrue(validate_seo.references_tailwind_cdn('<script type="module">import("//cdn.tailwindcss.com/3.4.17");</script>'))
        self.assertTrue(
            validate_seo.references_tailwind_cdn(
                '<script type="text/javascript; charset=utf-8">load("https://user:pass@cdn.tailwindcss.com/x.js");</script>'
            )
        )
        self.assertTrue(validate_seo.references_tailwind_cdn('<script>load("https://cdn.tailwindcss.com?v=1");</script>'))
        self.assertFalse(
            validate_seo.references_tailwind_cdn(
                '<script>const u = "https://cdn.tailwindcss.com@other.example/loader.js";</script>'
            )
        )
        self.assertFalse(
            validate_seo.references_tailwind_cdn(
                '<script>const u = "https://cdn.tailwindcss.com@foo,bar.example/loader.js";</script>'
            )
        )
        self.assertFalse(
            validate_seo.references_tailwind_cdn(
                '<script type="application/ld+json">{"note":"https://cdn.tailwindcss.com"}</script>'
            )
        )
        self.assertFalse(validate_seo.references_tailwind_cdn('<script>const u = "https://[broken/";</script>'))


if __name__ == "__main__":
    unittest.main()
