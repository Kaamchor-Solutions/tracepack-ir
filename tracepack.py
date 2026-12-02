"""Root launcher so `python -m tracepack` works from a source checkout."""

from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
ANALYZER = ROOT / "analyzer"
if str(ANALYZER) not in sys.path:
    sys.path.insert(0, str(ANALYZER))

from tracepack.cli import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
