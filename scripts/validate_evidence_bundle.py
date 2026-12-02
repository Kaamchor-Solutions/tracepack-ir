#!/usr/bin/env python3
"""Validate a TracePack IR evidence bundle."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ANALYZER = ROOT / "analyzer"
if str(ANALYZER) not in sys.path:
    sys.path.insert(0, str(ANALYZER))

from tracepack.evidence_loader import validate_input  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate TracePack IR evidence manifests and hashes.")
    parser.add_argument("--input", required=True, type=Path)
    args = parser.parse_args()
    ok, errors, warnings = validate_input(args.input)
    for warning in warnings:
        print(f"WARNING: {warning}")
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if ok:
        print(f"Validation passed for {args.input}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
