"""اختبارات شاملة للتحقق من الأمان وسلامة البيانات والثيمات الـ 3 واللغة الكردية وبناء صفحة مرصد ComsecIT."""
import base64
import hashlib
import json
import re
import unittest
from pathlib import Path

import build
import update

ROOT = Path(__file__).resolve().parent.parent


class SecurityAndIntegrityTests(unittest.TestCase):
    def test_config_sources_are_https_and_valid(self):
        cfg = json.loads((ROOT / "config.json").read_text("utf-8"))
        self.assertTrue(cfg.get("site_name"))
        self.assertTrue(cfg.get("site_url", "").startswith("https://"))
        self.assertTrue(cfg.get("repo_url", "").startswith("https://"))
        valid_sections = {"ai", "security", "internet", "apps", "networking", "servers", "printing"}
        seen_sections = set()
        for src in cfg["sources"]:
            self.assertTrue(src["name"].strip())
            self.assertTrue(src["url"].startswith("https://"), f"مصدر غير مشفر: {src['url']}")
            sec = src.get("section", "ai")
            self.assertIn(sec, valid_sections)
            seen_sections.add(sec)
        self.assertEqual(seen_sections, valid_sections)

    def test_catalog_companies_guides_and_cyber_risks_bilingual_valid(self):
        cat = json.loads((ROOT / "data" / "catalog.json").read_text("utf-8"))
        companies = cat.get("companies", [])
        self.assertGreaterEqual(len(companies), 30)
        valid_cats = {"ai", "networking", "servers", "printing"}
        for c in companies:
            self.assertTrue(c.get("name"))
            self.assertIn(c.get("category"), valid_cats)
            self.assertTrue(c.get("focus") and c.get("focus_ku"))
            self.assertTrue(c.get("country") and c.get("country_ku"))
            for field in ("website", "contact", "support"):
                if c.get(field):
                    self.assertTrue(c[field].startswith("https://"), f"رابط شركة غير آمن: {c}")
        guides = cat.get("guides", {})
        for key in ("internet", "networking", "servers", "printing"):
            self.assertGreaterEqual(len(guides.get(key, [])), 4)
            for g in guides[key]:
                for field in ("title", "title_ku", "tag", "tag_ku", "summary", "summary_ku"):
                    self.assertTrue(g.get(field), f"حقل ناقص في الدليل {key}: {field}")
        risks = cat.get("cyber_risks", [])
        self.assertGreaterEqual(len(risks), 20)
        valid_domains = {"apps", "networks", "servers", "global_errors"}
        seen_domains = set()
        for r in risks:
            self.assertIn(r.get("domain"), valid_domains)
            seen_domains.add(r["domain"])
            self.assertIn(r.get("severity"), {"critical", "high", "medium"})
            for field in ("code", "title", "title_ku", "cause", "cause_ku", "impact", "impact_ku", "mitigation", "mitigation_ku"):
                self.assertTrue(r.get(field), f"حقل ناقص في المخاطر: {field}")
        self.assertEqual(seen_domains, valid_domains)

    def test_news_data_schema_and_safe_urls(self):
        data = json.loads((ROOT / "data" / "news.json").read_text("utf-8"))
        for key in ("updated", "problems", "news", "repos", "releases", "advisories"):
            self.assertIn(key, data)
        update.parse_date(data["updated"])
        for item in data["news"]:
            self.assertTrue(item.get("title"))
            self.assertTrue(update.is_safe_article_url(item.get("url", "")), f"رابط خبر غير آمن: {item}")
            update.parse_date(item["date"])
        for repo in data["repos"]:
            self.assertTrue(update.is_safe_article_url(repo.get("url", "")), f"رابط مشروع غير آمن: {repo}")
            self.assertIsInstance(repo.get("stars"), int)
        for rel in data["releases"]:
            self.assertTrue(update.is_safe_article_url(rel.get("url", "")))
        for adv in data["advisories"]:
            self.assertTrue(update.is_safe_article_url(adv.get("url", "")))

    def test_ssrf_and_scheme_blocking(self):
        bad_urls = [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://example.com/feed.xml",
            "https://127.0.0.1/secret",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://192.168.1.1/admin",
            "https://localhost/test",
        ]
        for u in bad_urls:
            with self.subTest(url=u):
                with self.assertRaises(ValueError):
                    update.validate_url(u)
        self.assertEqual(
            update.validate_url("http://127.0.0.1:11434/v1/chat/completions", allow_local_http=True),
            "http://127.0.0.1:11434/v1/chat/completions",
        )

    def test_xml_entity_and_doctype_rejected(self):
        malicious_xml = (
            b'<?xml version="1.0"?>'
            b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            b"<rss><channel><item><title>&xxe;</title></item></channel></rss>"
        )
        with self.assertRaises(ValueError):
            update.read_feed(malicious_xml, {"name": "Test"})

    def test_read_feed_filters_unsafe_links_and_non_ai(self):
        sample = b"""<?xml version="1.0" encoding="utf-8"?>
        <rss><channel>
            <item>
                <title>Critical prompt injection in LLM server</title>
                <link>https://example.com/ai-bug</link>
                <pubDate>Thu, 24 Dec 2026 12:00:00 GMT</pubDate>
            </item>
            <item>
                <title>XSS test</title>
                <link>javascript:alert(1)</link>
                <pubDate>Thu, 24 Dec 2026 12:00:00 GMT</pubDate>
            </item>
            <item>
                <title>New iPhone business model review</title>
                <link>https://example.com/non-ai</link>
                <pubDate>Thu, 24 Dec 2026 12:00:00 GMT</pubDate>
            </item>
        </channel></rss>"""
        items = update.read_feed(sample, {"name": "Sec", "ai_only": True, "section": "security"})
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["url"], "https://example.com/ai-bug")
        self.assertEqual(items[0]["section"], "security")

    def test_blocked_words_use_word_boundaries(self):
        pat = update._blocked_pattern()
        self.assertIsNotNone(pat)
        self.assertTrue(pat.search("jailbreak tool for llm"))
        self.assertFalse(pat.search("unlocking next-gen ai workflows"))
        self.assertFalse(pat.search("firecracker microvm runner"))

    def test_translation_reply_validation(self):
        self.assertEqual(update.parse_translation_reply('```json\n["مرحباً", "اختبار"]\n```', 2), ["مرحباً", "اختبار"])
        with self.assertRaises(ValueError):
            update.parse_translation_reply('["فقط عنصر واحد"]', 2)
        with self.assertRaises(ValueError):
            update.parse_translation_reply('[{"injected": true}, "ok"]', 2)

    def test_safe_json_escapes_script_breakout(self):
        payload = {"title": '</script><script>alert("xss")</script> & \u2028'}
        encoded = build.safe_json_for_html(payload)
        self.assertNotIn("</script>", encoded)
        self.assertNotIn("<", encoded)
        self.assertNotIn(">", encoded)
        self.assertNotIn("&", encoded)
        self.assertNotIn("\u2028", encoded)
        self.assertEqual(json.loads(encoded), payload)

    def test_built_site_has_csp_three_themes_kurdish_and_controls(self):
        out_file = build.build(ROOT)
        html_text = out_file.read_text("utf-8")
        self.assertTrue((ROOT / "_site" / ".nojekyll").exists())
        self.assertIsNone(build.PLACEHOLDER_RE.search(html_text))
        for token in (
            'data-theme-val="sky"',
            'data-theme-val="claude"',
            'data-theme-val="gemini"',
            'data-lang-val="ar"',
            'data-lang-val="ku"',
            'id="omni"',
            'id="fontUp"',
            'id="fontDown"',
            'ڕوانگەی ComsecIT',
        ):
            self.assertIn(token, html_text)

        m_csp = re.search(r"script-src 'sha256-([^']+)'", html_text)
        self.assertIsNotNone(m_csp, "لم يُعثر على بصمة CSP في الصفحة المبنية")
        m_script = build.SCRIPT_RE.search(html_text)
        self.assertIsNotNone(m_script)
        expected_hash = base64.b64encode(hashlib.sha256(m_script.group(1).encode("utf-8")).digest()).decode("ascii")
        self.assertEqual(m_csp.group(1), expected_hash)


if __name__ == "__main__":
    unittest.main()
