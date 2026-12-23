"""Offline unit tests for D3 RegDiff."""

from __future__ import annotations

import sys
import unittest
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collector  # noqa: E402


class TestRegDiff(unittest.TestCase):
    def test_classify_track(self) -> None:
        self.assertEqual(
            collector.classify_track("Export Administration Regulations on Advanced Computing", "", ["BIS"]),
            "Compute & Export Control",
        )
        self.assertEqual(
            collector.classify_track("Copyrightability of Generative AI Outputs", "", ["Copyright Office"]),
            "Copyright & Training Data",
        )
        self.assertNotEqual(
            collector.classify_track("Department of Education Administration Grant", "", []),
            "AI Safety & Standards",
        )

    def test_days_until(self) -> None:
        self.assertEqual(collector.days_until("2026-12-30", date(2026, 12, 23)), 7)
        self.assertIsNone(collector.days_until(None, date(2026, 12, 23)))

    def test_detect_diffs_and_render(self) -> None:
        prev = {"2026-001": {"sig": "Old|Rule|2026-12-30|None", "schema_version": collector.SCHEMA_VERSION}}
        docs = [{
            "document_number": "2026-001",
            "title": "New AI Export Rule",
            "type": "Rule",
            "publication_date": "2026-12-20",
            "track": "Compute & Export Control",
            "comments_close_on": "2026-12-30",
            "days_to_comment_close": 7,
            "effective_on": None,
            "days_to_effective": None,
            "html_url": "https://www.federalregister.gov/d/2026-001",
        }]
        diffs = collector.detect_diffs(prev, docs, "2026-12-23")
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["change"], "updated_filing")
        # Legacy schema entry without schema_version must NOT emit a false migration diff.
        prev_legacy = {"2026-001": {"sig": "New AI Export Rule|Rule|None|None"}}
        self.assertEqual(collector.detect_diffs(prev_legacy, docs, "2026-12-23"), [])
        out = collector.render_html({
            "generated_at": "2026-12-23T00:00:00Z",
            "summary": {"documents_tracked": 1, "rules_and_proposed": 1, "open_comments_count": 1, "urgent_deadlines_30d": 1, "export_control_count": 1, "diffs_today": 1},
            "documents": docs,
        })
        self.assertIn("RegDiff", out)
        self.assertIn("2026-001", out)


if __name__ == "__main__":
    unittest.main()
