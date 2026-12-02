from __future__ import annotations

import contextlib
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from tracepack.cli import main


class CloudImportTests(unittest.TestCase):
    def test_cloud_only_message_trace_generates_customer_exposure_csv(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            exports = root / "cloud_exports"
            exports.mkdir()
            message_trace = exports / "m365_message_trace.csv"
            with message_trace.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(
                    handle,
                    fieldnames=[
                        "Received",
                        "Sender Address",
                        "Recipient Address",
                        "Subject",
                        "Status",
                        "Direction",
                        "Message ID",
                    ],
                )
                writer.writeheader()
                writer.writerow(
                    {
                        "Received": "2026-05-01T10:00:00Z",
                        "Sender Address": "accounts@lawfirm.example",
                        "Recipient Address": "client@example.net",
                        "Subject": "Updated wire payment instructions for settlement",
                        "Status": "Delivered",
                        "Direction": "Sent",
                        "Message ID": "<abc@lawfirm.example>",
                    }
                )
                writer.writerow(
                    {
                        "Received": "2026-05-01T10:05:00Z",
                        "Sender Address": "accounts@lawfirm.example",
                        "Recipient Address": "partner@lawfirm.example",
                        "Subject": "Internal note",
                        "Status": "Delivered",
                        "Direction": "Sent",
                        "Message ID": "<internal@lawfirm.example>",
                    }
                )

            inbox_rules = exports / "m365_inbox_rules_accounts.csv"
            with inbox_rules.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(
                    handle,
                    fieldnames=["Mailbox", "Name", "Enabled", "Description", "ForwardTo", "DeleteMessage"],
                )
                writer.writeheader()
                writer.writerow(
                    {
                        "Mailbox": "accounts@lawfirm.example",
                        "Name": "invoice redirect",
                        "Enabled": "True",
                        "Description": "Forward invoice mail externally",
                        "ForwardTo": "bad@example.org",
                        "DeleteMessage": "True",
                    }
                )

            output = root / "reports"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main(["analyze", "--input", str(root), "--output", str(output), "--case-id", "CASE-BEC-001"])

            self.assertEqual(code, 0, stderr.getvalue())
            exposure_path = output / "customer_exposure.csv"
            self.assertTrue(exposure_path.exists())
            rows = list(csv.DictReader(exposure_path.open("r", encoding="utf-8")))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["external_recipient"], "client@example.net")
            self.assertIn("payment_language", rows[0]["risk_flags"])

            report = json.loads((output / "final_report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["customer_exposure"]["summary"]["external_recipient_count"], 1)
            self.assertEqual(report["customer_exposure"]["summary"]["payment_themed_row_count"], 1)
            self.assertTrue(
                any(finding["source_rule"] == "CLOUD-BEC-CUSTOMER-EXPOSURE" for finding in report["findings"])
            )
            self.assertTrue(any(finding["source_rule"] == "CLOUD-MAILBOX-PERSISTENCE" for finding in report["findings"]))


if __name__ == "__main__":
    unittest.main()
