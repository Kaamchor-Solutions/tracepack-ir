from __future__ import annotations

import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "analyzer"))

from tracepack.evidence_loader import load_evidence
from tracepack.normalizer import normalize_bundles


FIXTURE = ROOT / "tests" / "fixtures" / "demo_case"


class NormalizerTests(unittest.TestCase):
    def test_normalizer_builds_expected_categories(self) -> None:
        bundles = load_evidence(FIXTURE, case_id_override="DEMO-001")
        timeline = normalize_bundles(bundles)
        categories = {event.category for event in timeline}
        self.assertIn("collection_summary", categories)
        self.assertIn("process_execution", categories)
        self.assertIn("scheduled_task", categories)
        self.assertIn("service_persistence", categories)
        self.assertIn("registry_persistence", categories)
        self.assertIn("startup_item", categories)
        self.assertIn("network_connection", categories)
        self.assertIn("dns_query", categories)
        self.assertIn("dns_cache", categories)
        self.assertIn("malware_detection", categories)
        self.assertIn("file_share_access", categories)
        self.assertIn("file_observation", categories)
        self.assertIn("process_access", categories)
        self.assertIn("process_snapshot", categories)
        self.assertIn("wmi_persistence", categories)


    def test_normalizer_redacts_encoded_command_payload(self) -> None:
        bundles = load_evidence(FIXTURE, case_id_override="DEMO-001")
        timeline = normalize_bundles(bundles)
        encoded = [
            event
            for event in timeline
            if event.category == "process_execution" and event.process == "powershell.exe"
        ]
        self.assertTrue(encoded)
        self.assertTrue(any("<redacted>" in (event.command_line_redacted or "") for event in encoded))
        self.assertTrue(all("SQBFAFgA" not in (event.command_line_redacted or "") for event in encoded))


    def test_normalizer_event_ids_are_stable_and_present(self) -> None:
        bundles = load_evidence(FIXTURE, case_id_override="DEMO-001")
        timeline = normalize_bundles(bundles)
        self.assertTrue(all(event.event_uid for event in timeline))
        self.assertEqual(len({event.event_uid for event in timeline}), len(timeline))
        self.assertTrue(all(event.raw_ref for event in timeline))


if __name__ == "__main__":
    unittest.main()
