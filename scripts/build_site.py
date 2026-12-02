#!/usr/bin/env python3
"""Regenerate the demo report that GitHub Pages publishes as site/index.html.

    python scripts/build_site.py

Runs the synthetic demo into a temporary folder and copies its HTML report.
No real evidence is involved.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANALYZER = ROOT / "analyzer"
if str(ANALYZER) not in sys.path:
    sys.path.insert(0, str(ANALYZER))

from tracepack.cli import main as tracepack_main  # noqa: E402


def main() -> int:
    site = ROOT / "site"
    site.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as temp_dir:
        out = Path(temp_dir) / "demo_out"
        code = tracepack_main(["demo", "--output", str(out)])
        if code:
            return code
        shutil.copyfile(out / "final_report.html", site / "index.html")
    (site / ".nojekyll").write_text("", encoding="utf-8")
    print(f"wrote {site / 'index.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
