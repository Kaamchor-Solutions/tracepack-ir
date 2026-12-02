"""Shared utility helpers for TracePack IR."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator


ENCODED_COMMAND_RE = re.compile(
    r"(?i)(?:-|/)(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})"
)
LONG_BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{80,}={0,2}\b")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def utc_now() -> str:
    """Return an ISO 8601 UTC timestamp using a Z suffix."""

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_utc(value: str | None) -> datetime | None:
    """Parse common UTC timestamp strings."""

    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def stable_json(data: Any) -> str:
    """Serialize data deterministically."""

    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def stable_sha256(data: Any) -> str:
    """Hash a JSON-serializable value deterministically."""

    return hashlib.sha256(stable_json(data).encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    """Return SHA-256 for a file."""

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, data: Any) -> None:
    """Write stable, pretty JSON."""

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def read_json(path: Path) -> Any:
    """Read a JSON file."""

    return json.loads(path.read_text(encoding="utf-8"))


def iter_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    """Yield JSON objects from a JSONL file, skipping blank lines."""

    if not path.exists():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                yield {
                    "_parse_error": str(exc),
                    "_line_number": line_number,
                    "_raw": truncate(line, 500),
                }
                continue
            if isinstance(value, dict):
                value["_line_number"] = line_number
                yield value


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    """Write rows as JSONL."""

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")


def truncate(value: Any, limit: int = 4000) -> str:
    """Return a safe bounded string representation."""

    text = "" if value is None else str(value)
    text = CONTROL_RE.sub("", text)
    if len(text) <= limit:
        return text
    return text[: limit - 15] + "...<truncated>"


def basename_windows(path_or_name: str | None) -> str | None:
    """Return a basename for Windows or POSIX paths."""

    if not path_or_name:
        return None
    text = str(path_or_name).replace("/", "\\")
    if "\\" in text:
        return text.rsplit("\\", 1)[-1].lower()
    return os.path.basename(text).lower()


def normalize_path_text(value: str | None) -> str:
    """Normalize a path-like value for case-insensitive matching."""

    return (value or "").replace("/", "\\").lower()


def redact_command_line(command_line: str | None) -> str | None:
    """Redact encoded payloads and long opaque strings from command lines."""

    if command_line is None:
        return None
    text = truncate(command_line, 3000)
    text = ENCODED_COMMAND_RE.sub(lambda m: m.group(0).replace(m.group(1), "<redacted>"), text)
    text = LONG_BASE64_RE.sub("<redacted_long_token>", text)
    return text


def has_encoded_command(command_line: str | None) -> bool:
    """Return true if command line contains PowerShell encoded-command syntax."""

    return bool(command_line and ENCODED_COMMAND_RE.search(command_line))


def looks_base64_decodable(value: str | None) -> bool:
    """Best-effort signal for synthetic tests and defensive summaries."""

    if not value:
        return False
    try:
        base64.b64decode(value + "===")
        return True
    except Exception:
        return False


def reset_directory(path: Path) -> None:
    """Remove and recreate a directory."""

    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def repo_root_from_file(file: str) -> Path:
    """Return the repository root from a module file under analyzer/tracepack."""

    return Path(file).resolve().parents[2]


def safe_relpath(path: Path, root: Path) -> str:
    """Return a slash-style path relative to root when possible."""

    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name
