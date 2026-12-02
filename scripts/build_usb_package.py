#!/usr/bin/env python3
"""Build a portable TracePack IR USB ZIP package."""

from __future__ import annotations

import argparse
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = "TracePack-IR"
EXCLUDE_PARTS = {".git", "__pycache__", ".pytest_cache", "dist", ".venv", "build"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo"}
EXCLUDE_DOC_PREFIXES = {"plans/", "ideation/", "solutions/", "media/"}


README_FIRST = """TracePack IR
============

Authorized-use, report-only incident-response triage kit.

This USB package does not remediate, delete, quarantine, execute malware, scan networks, or upload evidence.
Use it only with written authorization and preserve chain of custody.

Quick commands:
  python -m tracepack demo --output .\\demo_out
  python -m tracepack validate --input E:\\Evidence\\CASE-ID
  python -m tracepack analyze --input E:\\Evidence\\CASE-ID --output .\\reports --case-id CASE-001

Run collector:
  collector\\windows\\Run-Collector-As-Admin.cmd
"""


RUN_DEMO = """@echo off
setlocal
cd /d "%~dp0"
python -m tracepack demo --output "%~dp0demo_out"
pause
"""


RUN_ANALYZER = """@echo off
setlocal
cd /d "%~dp0"
echo Authorized-use, report-only software. This tool does not clean malware.
set /p EVIDENCE=Evidence input path: 
set /p REPORTS=Report output path: 
set /p CASEID=Case ID: 
python -m tracepack analyze --input "%EVIDENCE%" --output "%REPORTS%" --case-id "%CASEID%"
pause
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Build TracePack IR portable USB ZIP.")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    build_zip(args.output)
    print(f"Created USB package at {args.output}")
    return 0


def build_zip(output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        output.unlink()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        # Files written for Windows users get CRLF line endings.
        archive.writestr(f"{PACKAGE_ROOT}/README_FIRST.txt", _crlf(README_FIRST))
        archive.writestr(f"{PACKAGE_ROOT}/Run-Demo.cmd", _crlf(RUN_DEMO))
        archive.writestr(f"{PACKAGE_ROOT}/Run-Analyzer.cmd", _crlf(RUN_ANALYZER))
        for top_file in ["README.md", "LICENSE", "pyproject.toml", "Makefile", "tracepack.py"]:
            _add_file(archive, ROOT / top_file, f"{PACKAGE_ROOT}/{top_file}")
        for directory in ["collector", "analyzer", "schemas", "docs", "scripts"]:
            _add_tree(archive, ROOT / directory, f"{PACKAGE_ROOT}/{directory}")
        _add_tree(archive, ROOT / "analyzer" / "rules", f"{PACKAGE_ROOT}/rules")


def _crlf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


def _add_tree(archive: zipfile.ZipFile, source: Path, dest_prefix: str) -> None:
    for path in sorted(source.rglob("*")):
        if path.is_dir() or _excluded(path):
            continue
        rel = path.relative_to(source).as_posix()
        if source.name == "docs" and any(rel.startswith(prefix) for prefix in EXCLUDE_DOC_PREFIXES):
            continue
        _add_file(archive, path, f"{dest_prefix}/{rel}")


def _add_file(archive: zipfile.ZipFile, source: Path, dest: str) -> None:
    if source.exists() and not _excluded(source):
        archive.write(source, dest)


def _excluded(path: Path) -> bool:
    if path.suffix in EXCLUDE_SUFFIXES:
        return True
    if any(part.endswith(".egg-info") for part in path.parts):
        return True
    return any(part in EXCLUDE_PARTS for part in path.parts)


if __name__ == "__main__":
    raise SystemExit(main())
