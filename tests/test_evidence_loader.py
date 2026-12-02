from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tracepack.evidence_loader import load_evidence, validate_input


def _write_minimal_bundle(host_dir: Path, manifest_files: list[dict[str, object]]) -> None:
    host_dir.mkdir(parents=True)
    (host_dir / "host_summary.json").write_text(
        json.dumps(
            {
                "case_id": "CASE-001",
                "hostname": "HOST-01",
                "collection_started_utc": "2026-04-30T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    (host_dir / "event_summaries.jsonl").write_text("", encoding="utf-8")
    (host_dir / "manifest.json").write_text(
        json.dumps({"case_id": "CASE-001", "files": manifest_files}),
        encoding="utf-8",
    )


class EvidenceLoaderTests(unittest.TestCase):
    def test_validation_rejects_manifest_paths_outside_host_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            outside = root / "outside.txt"
            outside.write_text("not bundle evidence", encoding="utf-8")
            host_dir = root / "host_HOST-01"
            _write_minimal_bundle(
                host_dir,
                [
                    {"path": "host_summary.json"},
                    {"path": "event_summaries.jsonl"},
                    {"path": "../outside.txt", "sha256": "unused"},
                    {"path": "C:/Windows/win.ini", "sha256": "unused"},
                ],
            )

            ok, errors, _warnings = validate_input(root)

        self.assertFalse(ok)
        self.assertTrue(
            any("escapes host bundle: ../outside.txt" in error for error in errors),
            errors,
        )
        self.assertTrue(
            any("escapes host bundle: C:/Windows/win.ini" in error for error in errors),
            errors,
        )

    def test_load_evidence_records_malformed_json_as_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            host_dir = Path(temp_dir) / "host_HOST-01"
            _write_minimal_bundle(
                host_dir,
                [
                    {"path": "host_summary.json"},
                    {"path": "event_summaries.jsonl"},
                ],
            )
            (host_dir / "host_summary.json").write_text("{bad json", encoding="utf-8")

            bundles = load_evidence(Path(temp_dir), case_id_override="CASE-001")

        self.assertEqual(len(bundles), 1)
        self.assertIn("host_summary.json is not valid JSON", " ".join(bundles[0].validation_errors))

    def test_validation_rejects_malformed_optional_artifact_json(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            host_dir = Path(temp_dir) / "host_HOST-01"
            _write_minimal_bundle(
                host_dir,
                [
                    {"path": "host_summary.json"},
                    {"path": "event_summaries.jsonl"},
                    {"path": "dns_cache.json"},
                ],
            )
            (host_dir / "dns_cache.json").write_text("{bad json", encoding="utf-8")

            ok, errors, _warnings = validate_input(Path(temp_dir))

        self.assertFalse(ok)
        self.assertIn("dns_cache.json is not valid JSON", " ".join(errors))


if __name__ == "__main__":
    unittest.main()


class FixtureIntegrityTests(unittest.TestCase):
    """The committed fixture and freshly generated demo evidence both validate.

    Manifest hashes cover exact bytes, so these break if a writer starts
    emitting platform line endings or a checkout rewrites the fixture's.
    """

    def test_committed_fixture_validates(self) -> None:
        fixture = Path(__file__).parent / "fixtures" / "demo_case"
        ok, errors, _warnings = validate_input(fixture)
        self.assertTrue(ok, errors)

    def test_generated_demo_evidence_validates(self) -> None:
        from tracepack.demo_data import generate_demo_evidence

        with tempfile.TemporaryDirectory() as temp_dir:
            evidence = generate_demo_evidence(Path(temp_dir) / "evidence", reset=True)
            ok, errors, _warnings = validate_input(evidence)
            self.assertTrue(ok, errors)
            for path in evidence.rglob("*.json*"):
                self.assertNotIn(b"\r\n", path.read_bytes(), path)
