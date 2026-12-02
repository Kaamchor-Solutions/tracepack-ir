from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "analyzer"))

from tracepack.cli import analyze
from tracepack.report_writer import render_html_report


FIXTURE = ROOT / "tests" / "fixtures" / "demo_case"


class ReportWriterTests(unittest.TestCase):
    def test_analyze_writes_required_reports(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            tmp_path = Path(temp_dir)
            paths = analyze(FIXTURE, tmp_path, "DEMO-001")
            expected = {
                "report_json": "final_report.json",
                "report_txt": "final_report.txt",
                "report_html": "final_report.html",
                "timeline": "timeline.jsonl",
                "findings": "findings.json",
                "chain": "chain_of_custody.json",
            }
            for label, filename in expected.items():
                self.assertEqual(paths[label].name, filename)
                self.assertTrue(paths[label].exists())
                self.assertGreater(paths[label].stat().st_size, 0)

            report = json.loads((tmp_path / "final_report.json").read_text(encoding="utf-8"))
            findings = json.loads((tmp_path / "findings.json").read_text(encoding="utf-8"))
            self.assertEqual(report["case_id"], "DEMO-001")
            self.assertEqual(report["chain_of_custody_ref"], "chain_of_custody.json")
            self.assertIn("assessment", report)
            self.assertTrue(report["assessment"]["confirmed"])
            self.assertTrue(report["assessment"]["unknown"])
            self.assertTrue(findings)
            self.assertTrue(all(finding["evidence_event_ids"] for finding in findings))

    def test_html_report_is_static_and_escapes_untrusted_strings(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            tmp_path = Path(temp_dir)
            analyze(FIXTURE, tmp_path, "DEMO-001")
            html = (tmp_path / "final_report.html").read_text(encoding="utf-8").lower()
            self.assertNotIn("<script", html)
            self.assertNotIn("http://", html)
            self.assertNotIn("https://", html)
            self.assertNotIn("src=", html)

        rendered = render_html_report(
            {
                "case_id": "<script>alert(1)</script>",
                "generated_at_utc": "2026-04-28T00:00:00Z",
                "executive_summary": {
                    "plain_english_summary": "<img src=x onerror=alert(1)>",
                    "overall_severity": "high",
                    "overall_confidence": "medium",
                },
                "scope": {"hosts_examined": ["HOST<script>"]},
                "assessment": {
                    "confirmed": ["Confirmed <unsafe>"],
                    "likely": ["Likely <unsafe>"],
                    "unknown": ["Unknown <unsafe>"],
                },
                "findings": [
                    {
                        "finding_id": "F-1",
                        "severity": "high",
                        "confidence": "medium",
                        "title": "<script>alert(2)</script>",
                        "claim": "<b>unsafe</b>",
                        "evidence_event_ids": ["E-1"],
                    }
                ],
                "recommended_actions": {"immediate": ["Review <unsafe>"]},
                "attack_story": {"execution": ["<script>bad()</script>"]},
                "limitations": ["No <proof>"],
                "chain_of_custody_ref": "chain_of_custody.json",
            }
        ).lower()
        self.assertNotIn("<script", rendered)
        self.assertNotIn("<img", rendered)
        self.assertIn("&lt;script&gt;", rendered)


if __name__ == "__main__":
    unittest.main()
