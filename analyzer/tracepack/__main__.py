"""Module entrypoint for `python -m tracepack` when installed."""

from __future__ import annotations

from .cli import main


if __name__ == "__main__":
    raise SystemExit(main())
