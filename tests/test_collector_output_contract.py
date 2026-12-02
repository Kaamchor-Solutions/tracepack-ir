from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
COLLECTOR = ROOT / "collector" / "windows" / "collect_windows.ps1"
FIXTURE = ROOT / "tests" / "fixtures" / "demo_case"


class CollectorContractTests(unittest.TestCase):
    def test_collector_files_and_profiles_exist(self) -> None:
        expected = [
            "collect_windows.ps1",
            "Run-Collector-As-Admin.cmd",
            "collection_profile.minimal.json",
            "collection_profile.standard.json",
            "collection_profile.server.json",
            "README_COLLECTOR.md",
        ]
        for filename in expected:
            self.assertTrue((ROOT / "collector" / "windows" / filename).exists())

        for filename in expected:
            if filename.endswith(".json"):
                data = json.loads((ROOT / "collector" / "windows" / filename).read_text(encoding="utf-8"))
                self.assertTrue(data["name"])
                self.assertGreater(data["days_back"], 0)
                self.assertGreater(data["hash_size_limit_mb"], 0)


    def test_demo_fixture_matches_collector_contract(self) -> None:
        required = [
            "host_summary.json",
            "event_summaries.jsonl",
            "autoruns_summary.json",
            "dns_cache.json",
            "scheduled_tasks.json",
            "services.json",
            "network_connections.json",
            "processes.json",
            "users_groups.json",
            "recent_file_metadata.jsonl",
            "file_hashes.jsonl",
            "registry_persistence.json",
            "defender_status.json",
            "powershell_history_metadata.json",
            "wmi_persistence.json",
            "prefetch_metadata.json",
            "installed_programs.json",
            "manifest.json",
        ]
        host_dirs = sorted(FIXTURE.glob("host_*"))
        self.assertTrue(host_dirs)
        for host_dir in host_dirs:
            for filename in required:
                self.assertTrue((host_dir / filename).exists(), f"{host_dir.name} missing {filename}")
            manifest = json.loads((host_dir / "manifest.json").read_text(encoding="utf-8"))
            manifest_paths = {item["path"] for item in manifest["files"]}
            self.assertIn("host_summary.json", manifest_paths)
            self.assertIn("event_summaries.jsonl", manifest_paths)
            self.assertEqual(manifest["privacy_mode"], "metadata_first_no_file_content")


    def test_collector_contains_no_forbidden_collection_or_upload_primitives(self) -> None:
        text = COLLECTOR.read_text(encoding="utf-8").lower()
        forbidden = [
            "invoke-webrequest",
            "invoke-restmethod",
            "start-bitstransfer",
            "curl ",
            "wget ",
            "netcat",
            "mimikatz",
            "sekurlsa",
            "lsass.dmp",
            "procdump",
            "rundll32.exe comsvcs.dll",
        ]
        for token in forbidden:
            self.assertNotIn(token, text)


    def test_analyzer_uses_no_external_network_imports(self) -> None:
        forbidden = [
            "requests",
            "httpx",
            "urllib.request",
            "boto3",
            "openai",
            "google.cloud",
            "from socket",
            "import socket",
        ]
        analyzer_files = list((ROOT / "analyzer" / "tracepack").glob("*.py")) + list((ROOT / "scripts").glob("*.py"))
        for path in analyzer_files:
            text = path.read_text(encoding="utf-8").lower()
            for token in forbidden:
                self.assertNotIn(token, text, f"{token} found in {path}")

    def test_usb_package_excludes_generated_and_internal_files(self) -> None:
        from scripts.build_usb_package import build_zip

        with tempfile.TemporaryDirectory() as temp_dir:
            package_path = Path(temp_dir) / "tracepack-ir-usb.zip"
            build_zip(package_path)

            with zipfile.ZipFile(package_path) as archive:
                names = archive.namelist()

        self.assertIn("TracePack-IR/README_FIRST.txt", names)
        self.assertIn("TracePack-IR/collector/windows/collect_windows.ps1", names)
        self.assertIn("TracePack-IR/analyzer/tracepack/cli.py", names)
        forbidden_parts = [".git/", ".pytest_cache/", "__pycache__/", "demo_out/", "demo_reports/", "docs/plans/",
                           "docs/ideation/", "docs/solutions/", ".egg-info/", ".venv/"]
        for name in names:
            self.assertFalse(name.endswith(".pyc"), name)
            for part in forbidden_parts:
                self.assertNotIn(part, name)


if __name__ == "__main__":
    unittest.main()
