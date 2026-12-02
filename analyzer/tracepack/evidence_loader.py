"""Evidence bundle loading and validation."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from .cloud_imports import discover_cloud_export_files, validate_cloud_exports
from .models import EvidenceBundle
from .utils import iter_jsonl, read_json, safe_relpath, sha256_file


REQUIRED_HOST_FILES = [
    "host_summary.json",
    "event_summaries.jsonl",
    "manifest.json",
]

OPTIONAL_ARTEFACTS = [
    "autoruns_summary.json",
    "scheduled_tasks.json",
    "services.json",
    "network_connections.json",
    "users_groups.json",
    "recent_file_metadata.jsonl",
    "file_hashes.jsonl",
    "registry_persistence.json",
    "defender_status.json",
    "powershell_history_metadata.json",
    "processes.json",
    "dns_cache.json",
    "wmi_persistence.json",
    "prefetch_metadata.json",
    "installed_programs.json",
]


def discover_host_dirs(input_path: Path) -> list[Path]:
    """Find host evidence directories below an input folder."""

    input_path = input_path.resolve()
    if (input_path / "manifest.json").exists() and (input_path / "host_summary.json").exists():
        return [input_path]
    candidates = sorted(
        path for path in input_path.rglob("manifest.json") if (path.parent / "host_summary.json").exists()
    )
    return [path.parent for path in candidates]


def load_evidence(input_path: Path, case_id_override: str | None = None) -> list[EvidenceBundle]:
    """Load evidence bundles from a path."""

    host_dirs = discover_host_dirs(input_path)
    bundles: list[EvidenceBundle] = []
    for host_dir in host_dirs:
        errors, warnings = validate_host_dir(host_dir)
        manifest = _read_json_dict(host_dir / "manifest.json", errors)
        host_summary = _read_json_dict(host_dir / "host_summary.json", errors)

        case_id = case_id_override or str(
            host_summary.get("case_id") or manifest.get("case_id") or manifest.get("case", {}).get("case_id") or ""
        )
        hostname = str(host_summary.get("hostname") or manifest.get("hostname") or host_dir.name.removeprefix("host_"))
        host_id = str(host_summary.get("host_id") or hostname or host_dir.name)
        bundle = EvidenceBundle(
            case_id=case_id,
            host_id=host_id,
            hostname=hostname,
            source_path=host_dir,
            manifest=manifest,
            host_summary=host_summary,
            artefacts=load_artefacts(host_dir, errors),
            validation_errors=errors,
            validation_warnings=warnings,
        )
        bundles.append(bundle)
    return bundles


def load_artefacts(host_dir: Path, errors: list[str] | None = None) -> dict[str, Any]:
    """Load known artefact files from a host directory."""

    artefacts: dict[str, Any] = {}
    load_errors = errors if errors is not None else []
    for name in OPTIONAL_ARTEFACTS:
        path = host_dir / name
        if not path.exists():
            continue
        if name.endswith(".jsonl"):
            artefacts[name] = list(iter_jsonl(path))
        else:
            artefacts[name] = _read_json_any(path, load_errors)
    artefacts["event_summaries.jsonl"] = list(iter_jsonl(host_dir / "event_summaries.jsonl"))
    return artefacts


def validate_host_dir(host_dir: Path) -> tuple[list[str], list[str]]:
    """Validate the minimum host evidence contract and manifest hashes."""

    errors: list[str] = []
    warnings: list[str] = []
    for filename in REQUIRED_HOST_FILES:
        if not (host_dir / filename).exists():
            errors.append(f"Missing required file: {host_dir / filename}")

    manifest_path = host_dir / "manifest.json"
    if not manifest_path.exists():
        return errors, warnings

    try:
        manifest = read_json(manifest_path)
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"manifest.json is not valid JSON: {exc}")
        return errors, warnings
    if not isinstance(manifest, dict):
        errors.append("manifest.json must contain a JSON object")
        return errors, warnings

    host_summary_path = host_dir / "host_summary.json"
    if host_summary_path.exists():
        try:
            host_summary = read_json(host_summary_path)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"host_summary.json is not valid JSON: {exc}")
        else:
            if not isinstance(host_summary, dict):
                errors.append("host_summary.json must contain a JSON object")

    event_summaries_path = host_dir / "event_summaries.jsonl"
    if event_summaries_path.exists():
        for row in iter_jsonl(event_summaries_path):
            if "_parse_error" in row:
                errors.append(
                    f"event_summaries.jsonl line {row.get('_line_number')} is not valid JSON: {row.get('_parse_error')}"
                )

    for optional in OPTIONAL_ARTEFACTS:
        optional_path = host_dir / optional
        if not optional_path.exists():
            continue
        if optional.endswith(".jsonl"):
            for row in iter_jsonl(optional_path):
                if "_parse_error" in row:
                    errors.append(
                        f"{optional} line {row.get('_line_number')} is not valid JSON: {row.get('_parse_error')}"
                    )
            continue
        try:
            value = read_json(optional_path)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{optional} is not valid JSON: {exc}")
            continue
        if not isinstance(value, (dict, list)):
            warnings.append(f"{optional} should contain a JSON object or array")

    files = manifest.get("files")
    if not isinstance(files, list):
        errors.append("manifest.json must contain a files array")
        return errors, warnings

    manifest_names = {str(item.get("path", "")) for item in files if isinstance(item, dict)}
    for filename in REQUIRED_HOST_FILES:
        if filename != "manifest.json" and filename not in manifest_names:
            warnings.append(f"Manifest does not list required file: {filename}")

    for item in files:
        if not isinstance(item, dict):
            continue
        rel = str(item.get("path") or "")
        if not rel or rel == "manifest.json":
            continue
        target = _manifest_target(host_dir, rel)
        if target is None:
            errors.append(f"Manifest-listed file escapes host bundle: {rel}")
            continue
        if not target.exists():
            errors.append(f"Manifest-listed file is missing: {rel}")
            continue
        expected_hash = str(item.get("sha256") or "")
        if expected_hash:
            actual_hash = sha256_file(target)
            if actual_hash.lower() != expected_hash.lower():
                errors.append(f"SHA-256 mismatch for {rel}")
        expected_size = item.get("size_bytes")
        if expected_size is not None and target.stat().st_size != int(expected_size):
            errors.append(f"Size mismatch for {rel}")
    return errors, warnings


def _manifest_target(host_dir: Path, rel: str) -> Path | None:
    """Return a manifest target only when it stays inside the host bundle."""

    # Reject absolute paths in either flavour: a manifest written on Windows
    # (a drive letter or UNC path) may be read on any OS.
    if PurePosixPath(rel).is_absolute() or PureWindowsPath(rel).is_absolute() or PureWindowsPath(rel).drive:
        return None
    root = host_dir.resolve()
    target = (root / rel).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        return None
    return target


def _read_json_dict(path: Path, errors: list[str]) -> dict[str, Any]:
    value = _read_json_any(path, errors)
    if isinstance(value, dict):
        return value
    if path.exists():
        _add_error(errors, f"{safe_relpath(path, path.parent)} must contain a JSON object")
    return {}


def _read_json_any(path: Path, errors: list[str]) -> Any:
    if not path.exists():
        return {}
    try:
        return read_json(path)
    except (OSError, json.JSONDecodeError) as exc:
        _add_error(errors, f"{safe_relpath(path, path.parent)} is not valid JSON: {exc}")
        return {}


def _add_error(errors: list[str], message: str) -> None:
    if message not in errors:
        errors.append(message)


def validate_input(input_path: Path) -> tuple[bool, list[str], list[str]]:
    """Validate every bundle below an input path."""

    host_dirs = discover_host_dirs(input_path)
    cloud_files = discover_cloud_export_files(input_path)
    cloud_errors, cloud_warnings = validate_cloud_exports(input_path) if cloud_files else ([], [])
    if not host_dirs:
        if cloud_files:
            warnings = [f"No host evidence bundles found under {input_path}; cloud exports only will be analyzed."]
            warnings.extend(cloud_warnings)
            return not cloud_errors, cloud_errors, warnings
        return False, [f"No host evidence bundles or cloud_exports files found under {input_path}"], []
    errors: list[str] = []
    warnings: list[str] = []
    errors.extend(cloud_errors)
    warnings.extend(cloud_warnings)
    for host_dir in host_dirs:
        host_errors, host_warnings = validate_host_dir(host_dir)
        errors.extend(host_errors)
        warnings.extend(host_warnings)
        for optional in OPTIONAL_ARTEFACTS:
            if not (host_dir / optional).exists():
                warnings.append(f"Optional artefact missing for {host_dir.name}: {optional}")
    return not errors, errors, warnings
