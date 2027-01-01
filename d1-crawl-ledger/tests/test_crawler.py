"""Offline unit tests for D1 CrawlLedger."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collector  # noqa: E402


class TestCrawlLedger(unittest.TestCase):
    def test_parse_robots_bot_override_and_wildcard(self) -> None:
        robots = """
        # Comment line
        User-agent: *
        Allow: /

        User-agent: GPTBot
        Disallow: /

        User-agent: ClaudeBot
        Disallow: /private/
        """
        parsed = collector.parse_robots_txt(robots, ["GPTBot", "ClaudeBot", "OAI-SearchBot"])
        self.assertEqual(parsed["GPTBot"], "disallow")
        self.assertEqual(parsed["ClaudeBot"], "partial")
        self.assertEqual(parsed["OAI-SearchBot"], "allow")

    def test_diff_snapshots_detects_policy_change(self) -> None:
        prev = {
            "example.com": {
                "policy_sha256": "oldhash",
                "bot_policies": {"GPTBot": "allow"},
                "llms_txt_present": False,
                "llms_txt_sha256": None,
                "tdmrep_present": False,
                "tdmrep_sha256": None,
                "agent_json_present": False,
                "agent_json_sha256": None,
            }
        }
        cur = [
            {
                "domain": "example.com",
                "category": "ai_labs",
                "reachable": True,
                "policy_sha256": "newhash",
                "bot_policies": {"GPTBot": "disallow"},
                "llms_txt": {"status": 200, "present": True, "sha256": "abc"},
                "tdmrep": {"status": 404, "present": False, "sha256": None},
                "agent_json": {"status": 404, "present": False, "sha256": None},
            }
        ]
        diffs = collector.diff_snapshots(prev, cur, "2026-12-23")
        self.assertEqual(len(diffs), 1)
        self.assertIn("bot_policies", diffs[0]["changed_fields"])
        self.assertIn("llms_txt_presence", diffs[0]["changed_fields"])

    def test_render_html_contains_kpis(self) -> None:
        payload = {
            "generated_at": "2026-12-23T00:00:00Z",
            "summary": {
                "domains_scanned": 1,
                "reachable_count": 1,
                "strict_block_count": 1,
                "llms_txt_count": 0,
                "tdmrep_count": 0,
                "agent_json_count": 0,
                "diffs_today": 0,
            },
            "domains": [
                {
                    "domain": "example.com",
                    "category": "ai_labs",
                    "bot_policies": {"GPTBot": "disallow", "ClaudeBot": "allow", "OAI-SearchBot": "allow"},
                    "llms_txt": {"present": False},
                    "tdmrep": {"present": False},
                    "agent_json": {"present": False},
                    "policy_sha256": "1234567890abcdef",
                }
            ],
        }
        out = collector.render_html(payload)
        self.assertIn("CrawlLedger", out)
        self.assertIn("example.com", out)

    def test_parse_tdmrep_w3c_array_and_x_robots_diff(self) -> None:
        self.assertEqual(collector._parse_tdmrep('[{"location":"/","tdm-reservation":1}]'), (True, True))
        self.assertEqual(collector._parse_tdmrep('{"hello":"world"}'), (True, False))
        self.assertEqual(collector._parse_tdmrep('not json'), (False, False))

        prev = {
            "example.com": {
                "policy_sha256": "h1",
                "bot_policies": {"GPTBot": "allow"},
                "llms_txt_present": False, "llms_txt_sha256": None,
                "tdmrep_present": False, "tdmrep_sha256": None,
                "agent_json_present": False, "agent_json_sha256": None,
                "x_robots_tag": None, "content_signal": None,
            }
        }
        cur = [{
            "domain": "example.com", "category": "ai_labs", "reachable": True, "policy_sha256": "h2",
            "robots_fetch_state": "ok",
            "bot_policies": {"GPTBot": "allow"},
            "llms_txt": {"status": 404, "present": False, "sha256": None},
            "tdmrep": {"status": 404, "present": False, "sha256": None},
            "agent_json": {"status": 404, "present": False, "sha256": None},
            "x_robots_tag": "noai, noimageai", "content_signal": None,
        }]
        diffs = collector.diff_snapshots(prev, cur, "2026-12-23")
        self.assertEqual(len(diffs), 1)
        self.assertIn("x_robots_tag", diffs[0]["changed_fields"])

    def test_robots_fetch_error_never_emits_false_bot_diff(self) -> None:
        prev = {
            "developer.mozilla.org": {
                "policy_sha256": "oldhash",
                "robots_fetch_state": "ok",
                "bot_policies": {"GPTBot": "partial", "ClaudeBot": "partial"},
                "llms_txt_status": 404, "llms_txt_present": False, "llms_txt_sha256": None,
                "tdmrep_status": 404, "tdmrep_present": False, "tdmrep_sha256": None,
                "agent_json_status": 404, "agent_json_present": False, "agent_json_sha256": None,
                "x_robots_tag": None, "content_signal": None,
            }
        }
        cur = [{
            "domain": "developer.mozilla.org", "category": "dev_docs", "reachable": True, "policy_sha256": "newhash",
            "robots_fetch_state": "http_error",
            "bot_policies": {"GPTBot": "unspecified", "ClaudeBot": "unspecified"},
            "llms_txt": {"status": 503, "present": False, "sha256": None},
            "tdmrep": {"status": 404, "present": False, "sha256": None},
            "agent_json": {"status": 404, "present": False, "sha256": None},
            "x_robots_tag": None, "content_signal": None,
        }]
        self.assertEqual(collector.diff_snapshots(prev, cur, "2026-12-23"), [])

    def test_empty_or_html_robots_and_shanghai_date(self) -> None:
        dt_utc = datetime(2027, 1, 1, 17, 5, 0, tzinfo=timezone.utc)
        self.assertEqual(collector.shanghai_date_str(dt_utc), "2027-01-02")
        self.assertFalse(collector._is_valid_robots_txt(200, "", {"content-type": "text/plain"}))
        self.assertFalse(collector._is_valid_robots_txt(200, "<!doctype html><body>wait</body>", {"content-type": "text/html"}))
        self.assertTrue(collector._is_valid_robots_txt(200, "User-agent: *\nAllow: /\n", {"content-type": "text/plain"}))

        def _fake_fetch(_opener, url: str, **_kw):
            if url.endswith("/robots.txt"):
                return 200, "", {"content-type": "text/plain"}
            return 404, "", {}

        with mock.patch.object(collector, "_fetch_url", side_effect=_fake_fetch):
            rec = collector.audit_domain("deepmind.google", "ai_labs", collector._make_opener())
        self.assertEqual(rec["robots_fetch_state"], "invalid_response")
        prev = {
            "deepmind.google": {
                "policy_sha256": "oldhash",
                "robots_fetch_state": "ok",
                "bot_policies": {"GPTBot": "allow"},
                "llms_txt_status": 404, "llms_txt_present": False, "llms_txt_sha256": None,
                "tdmrep_status": 404, "tdmrep_present": False, "tdmrep_sha256": None,
                "agent_json_status": 404, "agent_json_present": False, "agent_json_sha256": None,
                "x_robots_tag": None, "content_signal": None,
            }
        }
        self.assertEqual(collector.diff_snapshots(prev, [rec], "2027-01-02"), [])

    def test_403_and_429_never_emit_presence_loss_diff(self) -> None:
        prev = {
            "example.com": {
                "policy_sha256": "oldhash",
                "robots_fetch_state": "ok",
                "bot_policies": {"GPTBot": "allow"},
                "llms_txt_status": 200, "llms_txt_present": True, "llms_txt_sha256": "sha1",
                "tdmrep_status": 200, "tdmrep_present": True, "tdmrep_sha256": "sha2",
                "agent_json_status": 404, "agent_json_present": False, "agent_json_sha256": None,
                "x_robots_tag": None, "content_signal": None,
            }
        }
        cur = [{
            "domain": "example.com", "category": "ai_labs", "reachable": True, "policy_sha256": "newhash",
            "robots_fetch_state": "ok",
            "bot_policies": {"GPTBot": "allow"},
            "llms_txt": {"status": 429, "present": False, "sha256": None},
            "tdmrep": {"status": 403, "present": False, "sha256": None},
            "agent_json": {"status": 404, "present": False, "sha256": None},
            "x_robots_tag": None, "content_signal": None,
        }]
        self.assertEqual(collector.diff_snapshots(prev, cur, "2026-12-23"), [])

    def test_empty_or_html_robots_and_shanghai_date(self) -> None:
        dt_utc = datetime(2027, 1, 1, 17, 5, 0, tzinfo=timezone.utc)
        self.assertEqual(collector.shanghai_date_str(dt_utc), "2027-01-02")
        self.assertFalse(collector._is_valid_robots_txt(200, "", {"content-type": "text/plain"}))
        self.assertFalse(collector._is_valid_robots_txt(200, "<!doctype html><body>wait</body>", {"content-type": "text/html"}))
        self.assertTrue(collector._is_valid_robots_txt(200, "User-agent: *\nAllow: /\n", {"content-type": "text/plain"}))

        def _fake_fetch(_opener, url: str, **_kw):
            if url.endswith("/robots.txt"):
                return 200, "", {"content-type": "text/plain"}
            return 404, "", {}

        with mock.patch.object(collector, "_fetch_url", side_effect=_fake_fetch):
            rec = collector.audit_domain("deepmind.google", "ai_labs", collector._make_opener())
        self.assertEqual(rec["robots_fetch_state"], "invalid_response")
        prev = {
            "deepmind.google": {
                "policy_sha256": "oldhash",
                "robots_fetch_state": "ok",
                "bot_policies": {"GPTBot": "allow"},
                "llms_txt_status": 404, "llms_txt_present": False, "llms_txt_sha256": None,
                "tdmrep_status": 404, "tdmrep_present": False, "tdmrep_sha256": None,
                "agent_json_status": 404, "agent_json_present": False, "agent_json_sha256": None,
                "x_robots_tag": None, "content_signal": None,
            }
        }
        self.assertEqual(collector.diff_snapshots(prev, [rec], "2027-01-02"), [])


if __name__ == "__main__":
    unittest.main()
