"""HTML escaping helpers for untrusted evidence and report fields."""

from __future__ import annotations

import html
from typing import Any

from .utils import truncate


def escape(value: Any, limit: int = 4000) -> str:
    """Escape a value for HTML element text."""

    return html.escape(truncate(value, limit), quote=True)


def escape_attr(value: Any, limit: int = 1000) -> str:
    """Escape a value for HTML attributes."""

    return html.escape(truncate(value, limit), quote=True)
