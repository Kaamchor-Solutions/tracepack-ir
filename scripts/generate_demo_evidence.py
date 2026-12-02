#!/usr/bin/env python3
"""Generate TracePack IR synthetic demo evidence."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ANALYZER = ROOT / "analyzer"
if str(ANALYZER) not in sys.path:
    sys.path.insert(0, str(ANALYZER))

from tracepack.demo_data import generate_demo_evidence  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate safe synthetic TracePack IR evidence.")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    path = generate_demo_evidence(args.output, reset=True)
    print(f"Generated synthetic evidence at {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
