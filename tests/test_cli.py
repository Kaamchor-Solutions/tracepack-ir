from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from tracepack.cli import main


def _invalid_bundle(root: Path) -> Path:
    host_dir = root / "host_HOST-01"
    host_dir.mkdir(parents=True)
    (host_dir / "host_summary.json").write_text("{bad json", encoding="utf-8")
    (host_dir / "event_summaries.jsonl").write_text("", encoding="utf-8")
    (host_dir / "manifest.json").write_text(
        json.dumps(
            {
                "case_id": "CASE-001",
                "files": [
                    {"path": "host_summary.json"},
                    {"path": "event_summaries.jsonl"},
                ],
            }
        ),
        encoding="utf-8",
    )
    return root


class CliTests(unittest.TestCase):
    def test_analyze_refuses_invalid_evidence_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            evidence = _invalid_bundle(root / "evidence")
            output = root / "reports"
            stderr = io.StringIO()

            with contextlib.redirect_stderr(stderr):
                code = main(["analyze", "--input", str(evidence), "--output", str(output), "--case-id", "CASE-001"])

            self.assertEqual(code, 1)
            self.assertIn("Evidence validation failed", stderr.getvalue())
            self.assertFalse(output.exists())

    def test_analyze_allow_invalid_writes_gap_aware_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            evidence = _invalid_bundle(root / "evidence")
            output = root / "reports"
            stderr = io.StringIO()
            stdout = io.StringIO()

            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
                code = main(
                    [
                        "analyze",
                        "--input",
                        str(evidence),
                        "--output",
                        str(output),
                        "--case-id",
                        "CASE-001",
                        "--allow-invalid",
                    ]
                )

            self.assertEqual(code, 0)
            self.assertIn("validation error allowed", stderr.getvalue())
            self.assertTrue((output / "final_report.json").exists())


if __name__ == "__main__":
    unittest.main()
