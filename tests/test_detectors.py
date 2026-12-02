from __future__ import annotations

import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "analyzer"))

from tracepack.detectors import detect_findings
from tracepack.evidence_loader import load_evidence
from tracepack.normalizer import normalize_bundles


FIXTURE = ROOT / "tests" / "fixtures" / "demo_case"
RULES = ROOT / "analyzer" / "rules"


def _findings():
    bundles = load_evidence(FIXTURE, case_id_override="DEMO-001")
    timeline = normalize_bundles(bundles)
    return detect_findings(timeline, bundles, RULES)


class DetectorTests(unittest.TestCase):
    def test_detectors_find_required_demo_scenarios(self) -> None:
        findings = _findings()
        rules = {finding.source_rule for finding in findings}
        self.assertIn("WIN-PHISH-001", rules)
        self.assertIn("WIN-PS-ENCODED", rules)
        self.assertIn("WIN-PS-DOWNLOAD-ARGS", rules)
        self.assertIn("WIN-TASK-USERPATH", rules)
        self.assertIn("WIN-SVC-USERPATH", rules)
        self.assertIn("WIN-RUNKEY-USERPATH", rules)
        self.assertIn("WIN-STARTUP-ITEM", rules)
        self.assertIn("WIN-DEFENDER-DETECTION", rules)
        self.assertIn("WIN-LSASS-ACCESS", rules)
        self.assertIn("WIN-AUTH-FAILED-THEN-SUCCESS", rules)
        self.assertIn("WIN-NET-SCRIPT", rules)
        self.assertIn("WIN-DNS-SCRIPT", rules)
        self.assertIn("WIN-CORR-MULTIHOST", rules)
        self.assertIn("WIN-DATA-SHARE-VOLUME", rules)
        self.assertIn("WIN-EVIDENCE-GAP", rules)


    def test_every_finding_has_evidence_references(self) -> None:
        findings = _findings()
        self.assertTrue(findings)
        for finding in findings:
            self.assertTrue(finding.evidence_event_ids, finding.title)
            self.assertTrue(finding.evidence_summary, finding.title)
            self.assertTrue(finding.finding_id.startswith("F-"))


    def test_findings_have_expected_severity_and_confidence_values(self) -> None:
        allowed_severity = {"critical", "high", "medium", "low", "info"}
        allowed_confidence = {"high", "medium", "low"}
        for finding in _findings():
            self.assertIn(finding.severity, allowed_severity)
            self.assertIn(finding.confidence, allowed_confidence)


if __name__ == "__main__":
    unittest.main()
