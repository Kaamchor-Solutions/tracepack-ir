"""Normalize TracePack host artefacts into a timeline."""

from __future__ import annotations

from typing import Any

from .models import EvidenceBundle, NormalizedEvent
from .utils import (
    basename_windows,
    normalize_path_text,
    redact_command_line,
    stable_sha256,
    truncate,
)


PROCESS_EVENT_IDS = {4688, 1}
LOGON_EVENT_IDS = {4624, 4625, 4634, 4648, 4672, 4768, 4769, 4776}
SCHEDULED_TASK_EVENT_IDS = {4698, 4702, 106, 140, 200}
SERVICE_EVENT_IDS = {4697, 7045}
USER_EVENT_IDS = {4720, 4722, 4724, 4728, 4732, 4738, 4740}
FILE_SHARE_EVENT_IDS = {5140, 5145}
DEFENDER_EVENT_IDS = {1116, 1117, 5007}
SYSMON_NET_EVENT_IDS = {3}
SYSMON_DNS_EVENT_IDS = {22}
SYSMON_PROCESS_ACCESS_EVENT_IDS = {10}
LOG_CLEAR_EVENT_IDS = {1102}
WMI_EVENT_IDS = {5857, 5858, 5860, 5861}


def normalize_bundles(bundles: list[EvidenceBundle]) -> list[NormalizedEvent]:
    """Normalize all loaded bundles into sorted timeline events."""

    events: list[NormalizedEvent] = []
    for bundle in bundles:
        events.append(_collection_event(bundle))
        events.extend(_normalize_event_summaries(bundle))
        events.extend(_normalize_json_artefacts(bundle))
    events.sort(key=lambda event: (event.timestamp_utc or "", event.host, event.raw_ref))
    return events


def _collection_event(bundle: EvidenceBundle) -> NormalizedEvent:
    raw = {
        "host_summary": bundle.host_summary,
        "validation_warnings": bundle.validation_warnings,
        "validation_errors": bundle.validation_errors,
    }
    timestamp = bundle.host_summary.get("collection_started_utc") or bundle.manifest.get("collection_started_utc")
    uid = stable_sha256({"type": "collection_summary", "host": bundle.hostname, "timestamp": timestamp, "raw": raw})
    warnings = list(bundle.host_summary.get("warnings") or []) + bundle.validation_warnings
    return NormalizedEvent(
        event_uid=uid,
        timestamp_utc=timestamp,
        host=bundle.hostname,
        source="host_summary",
        event_id="collection",
        category="collection_summary",
        summary=f"Evidence collection summary for {bundle.hostname}",
        raw_ref=f"{bundle.source_path.name}/host_summary.json",
        raw=raw,
        tags=["evidence_gap"] if warnings else [],
    )


def _normalize_event_summaries(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    for row in bundle.artefacts.get("event_summaries.jsonl", []):
        fields = row.get("fields") if isinstance(row.get("fields"), dict) else {}
        event_id = _as_int(row.get("event_id"))
        category = _category_for_event(row.get("source"), event_id)
        timestamp = row.get("timestamp_utc")
        process_path = _first_field(
            fields,
            [
                "NewProcessName",
                "Image",
                "SourceImage",
                "ProcessName",
                "Application",
                "ServiceFileName",
                "FileName",
            ],
        )
        command_line = _first_field(fields, ["CommandLine", "Command", "ScriptBlockText", "CommandLineText"])
        parent_path = _first_field(fields, ["ParentProcessName", "ParentImage", "ParentProcessPath"])
        remote_ip = _first_field(
            fields,
            ["DestinationIp", "DestinationIpAddress", "IpAddress", "SourceNetworkAddress", "RemoteAddress"],
        )
        remote_port = _first_field(fields, ["DestinationPort", "RemotePort", "Port"])
        domain = _first_field(fields, ["QueryName", "DestinationHostname", "DomainName"])
        actor = row.get("user") or _first_field(fields, ["SubjectUserName", "TargetUserName", "AccountName", "User"])
        file_hash = _extract_hash(_first_field(fields, ["SHA256", "Hash", "Hashes"]))
        registry_key = _first_field(fields, ["TargetObject", "RegistryKey", "KeyPath"])
        raw_ref = f"{bundle.source_path.name}/event_summaries.jsonl:{row.get('_line_number', '')}"
        summary = _summary_for_event(category, row, fields)
        raw = dict(row)
        uid = stable_sha256(
            {
                "timestamp": timestamp,
                "host": bundle.hostname,
                "source": row.get("source"),
                "event_id": event_id,
                "fields": fields,
                "raw_ref": raw_ref,
            }
        )
        events.append(
            NormalizedEvent(
                event_uid=uid,
                timestamp_utc=timestamp,
                host=str(row.get("host") or bundle.hostname),
                source=str(row.get("source") or "event_summaries"),
                event_id=event_id,
                category=category,
                actor=actor,
                process=basename_windows(process_path),
                parent_process=basename_windows(parent_path),
                command_line_redacted=redact_command_line(command_line),
                path=process_path,
                remote_ip=remote_ip,
                remote_port=remote_port,
                domain=domain,
                file_hash=file_hash,
                registry_key=registry_key,
                summary=summary,
                mitre_candidates=_mitre_candidates(category, process_path, command_line),
                raw_ref=raw_ref,
                raw=raw,
                tags=_tags_for_event(category, fields, command_line, process_path),
            )
        )
    return events


def _normalize_json_artefacts(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    events.extend(_tasks_to_events(bundle))
    events.extend(_services_to_events(bundle))
    events.extend(_registry_to_events(bundle))
    events.extend(_autoruns_to_events(bundle))
    events.extend(_network_to_events(bundle))
    events.extend(_file_hashes_to_events(bundle))
    events.extend(_recent_file_metadata_to_events(bundle))
    events.extend(_defender_to_events(bundle))
    events.extend(_processes_to_events(bundle))
    events.extend(_dns_cache_to_events(bundle))
    events.extend(_wmi_persistence_to_events(bundle))
    events.extend(_prefetch_to_events(bundle))
    return events


def _tasks_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    tasks = bundle.artefacts.get("scheduled_tasks.json", [])
    if isinstance(tasks, dict):
        tasks = tasks.get("tasks", [])
    events: list[NormalizedEvent] = []
    for index, task in enumerate(tasks or [], 1):
        if not isinstance(task, dict):
            continue
        action = task.get("action_path") or task.get("execute") or task.get("command") or task.get("Actions")
        command = " ".join(str(x) for x in [action, task.get("arguments") or task.get("action_arguments")] if x)
        timestamp = task.get("created_utc") or task.get("modified_utc") or bundle.host_summary.get("collection_started_utc")
        events.append(
            _make_event(
                bundle,
                category="scheduled_task",
                source="scheduled_tasks.json",
                event_id="scheduled_task",
                timestamp=timestamp,
                process=basename_windows(str(action) if action else None),
                path=str(action) if action else None,
                command_line=command or None,
                summary=f"Scheduled task {task.get('task_name') or task.get('name') or '<unknown>'} references {action}",
                raw_ref=f"{bundle.source_path.name}/scheduled_tasks.json:{index}",
                raw=task,
            )
        )
    return events


def _services_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    services = bundle.artefacts.get("services.json", [])
    if isinstance(services, dict):
        services = services.get("services", [])
    events: list[NormalizedEvent] = []
    for index, svc in enumerate(services or [], 1):
        if not isinstance(svc, dict):
            continue
        path = svc.get("path_name") or svc.get("PathName") or svc.get("binary_path") or svc.get("BinaryPathName")
        events.append(
            _make_event(
                bundle,
                category="service_persistence",
                source="services.json",
                event_id="service",
                timestamp=svc.get("created_utc") or bundle.host_summary.get("collection_started_utc"),
                process=basename_windows(str(path) if path else None),
                path=str(path) if path else None,
                command_line=str(path) if path else None,
                summary=f"Service {svc.get('name') or svc.get('Name') or '<unknown>'} binary path {path}",
                raw_ref=f"{bundle.source_path.name}/services.json:{index}",
                raw=svc,
            )
        )
    return events


def _registry_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    registry = bundle.artefacts.get("registry_persistence.json", {})
    rows: list[dict[str, Any]] = []
    if isinstance(registry, dict):
        for key in ["run_keys", "runonce_keys", "entries"]:
            value = registry.get(key)
            if isinstance(value, list):
                rows.extend(value)
    elif isinstance(registry, list):
        rows = registry
    events: list[NormalizedEvent] = []
    for index, entry in enumerate(rows, 1):
        if not isinstance(entry, dict):
            continue
        path = entry.get("data") or entry.get("value_data") or entry.get("command")
        registry_key = entry.get("key") or entry.get("path")
        events.append(
            _make_event(
                bundle,
                category="registry_persistence",
                source="registry_persistence.json",
                event_id="registry_run_key",
                timestamp=entry.get("last_write_utc") or bundle.host_summary.get("collection_started_utc"),
                process=basename_windows(str(path) if path else None),
                path=str(path) if path else None,
                command_line=str(path) if path else None,
                registry_key=str(registry_key) if registry_key else None,
                summary=f"Registry persistence value {entry.get('value_name') or '<unknown>'} under {registry_key}",
                raw_ref=f"{bundle.source_path.name}/registry_persistence.json:{index}",
                raw=entry,
                tags=["persistence"],
            )
        )
    return events


def _autoruns_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    autoruns = bundle.artefacts.get("autoruns_summary.json", {})
    rows: list[dict[str, Any]] = []
    if isinstance(autoruns, dict):
        for key in ["startup_folders", "startup_items", "run_keys"]:
            value = autoruns.get(key)
            if isinstance(value, list):
                rows.extend(value)
    elif isinstance(autoruns, list):
        rows = autoruns
    events: list[NormalizedEvent] = []
    for index, entry in enumerate(rows, 1):
        if not isinstance(entry, dict):
            continue
        path = entry.get("path") or entry.get("target") or entry.get("command") or entry.get("data")
        category = "startup_item" if "startup" in normalize_path_text(str(path)) else "autorun"
        events.append(
            _make_event(
                bundle,
                category=category,
                source="autoruns_summary.json",
                event_id="autorun",
                timestamp=entry.get("modified_utc") or entry.get("last_write_utc") or bundle.host_summary.get("collection_started_utc"),
                process=basename_windows(str(path) if path else None),
                path=str(path) if path else None,
                command_line=str(path) if path else None,
                summary=f"Autorun entry {entry.get('name') or entry.get('value_name') or '<unknown>'} references {path}",
                raw_ref=f"{bundle.source_path.name}/autoruns_summary.json:{index}",
                raw=entry,
                tags=["persistence"],
            )
        )
    return events


def _network_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    rows = bundle.artefacts.get("network_connections.json", [])
    if isinstance(rows, dict):
        rows = rows.get("connections", [])
    events: list[NormalizedEvent] = []
    for index, row in enumerate(rows or [], 1):
        if not isinstance(row, dict):
            continue
        process = row.get("process") or row.get("process_name") or row.get("OwningProcessName")
        events.append(
            _make_event(
                bundle,
                category="network_connection",
                source="network_connections.json",
                event_id="connection",
                timestamp=row.get("timestamp_utc") or bundle.host_summary.get("collection_started_utc"),
                process=basename_windows(str(process) if process else None),
                path=row.get("process_path"),
                remote_ip=row.get("remote_ip") or row.get("RemoteAddress"),
                remote_port=row.get("remote_port") or row.get("RemotePort"),
                summary=f"Network connection from {process} to {row.get('remote_ip') or row.get('RemoteAddress')}:{row.get('remote_port') or row.get('RemotePort')}",
                raw_ref=f"{bundle.source_path.name}/network_connections.json:{index}",
                raw=row,
            )
        )
    return events


def _file_hashes_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    for row in bundle.artefacts.get("file_hashes.jsonl", []):
        if not isinstance(row, dict):
            continue
        path = row.get("path")
        events.append(
            _make_event(
                bundle,
                category="file_observation",
                source="file_hashes.jsonl",
                event_id="file_hash",
                timestamp=row.get("modified_utc") or row.get("timestamp_utc") or bundle.host_summary.get("collection_started_utc"),
                process=basename_windows(str(path) if path else None),
                path=str(path) if path else None,
                file_hash=row.get("sha256"),
                summary=f"File hash observed for {path}",
                raw_ref=f"{bundle.source_path.name}/file_hashes.jsonl:{row.get('_line_number', '')}",
                raw=row,
            )
        )
    return events


def _recent_file_metadata_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    for row in bundle.artefacts.get("recent_file_metadata.jsonl", []):
        if not isinstance(row, dict):
            continue
        path = row.get("path")
        events.append(
            _make_event(
                bundle,
                category="file_observation",
                source="recent_file_metadata.jsonl",
                event_id="recent_file",
                timestamp=row.get("modified_utc") or row.get("created_utc") or bundle.host_summary.get("collection_started_utc"),
                process=basename_windows(str(path) if path else None),
                path=str(path) if path else None,
                summary=f"Recent file metadata observed for {path}",
                raw_ref=f"{bundle.source_path.name}/recent_file_metadata.jsonl:{row.get('_line_number', '')}",
                raw=row,
            )
        )
    return events


def _defender_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    defender = bundle.artefacts.get("defender_status.json", {})
    if not isinstance(defender, dict):
        return []
    events: list[NormalizedEvent] = []
    for index, threat in enumerate(defender.get("threat_history") or [], 1):
        if not isinstance(threat, dict):
            continue
        events.append(
            _make_event(
                bundle,
                category="malware_detection",
                source="defender_status.json",
                event_id="defender_threat",
                timestamp=threat.get("timestamp_utc") or bundle.host_summary.get("collection_started_utc"),
                path=threat.get("path"),
                file_hash=threat.get("sha256"),
                summary=f"Defender threat {threat.get('threat_name') or '<unknown>'} observed",
                raw_ref=f"{bundle.source_path.name}/defender_status.json:{index}",
                raw=threat,
            )
        )
    return events


def _processes_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    for index, row in enumerate(_artifact_rows(bundle.artefacts.get("processes.json")), 1):
        path = row.get("ExecutablePath") or row.get("executable_path") or row.get("Path")
        command = row.get("CommandLine") or row.get("command_line")
        process = row.get("Name") or row.get("process") or path
        events.append(
            _make_event(
                bundle,
                category="process_snapshot",
                source="processes.json",
                event_id="process_snapshot",
                timestamp=bundle.host_summary.get("collection_started_utc"),
                process=basename_windows(str(process) if process else None),
                path=str(path) if path else None,
                command_line=str(command) if command else None,
                summary=f"Running process snapshot entry for {process}",
                raw_ref=f"{bundle.source_path.name}/processes.json:{index}",
                raw=row,
            )
        )
    return events


def _dns_cache_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    data = bundle.artefacts.get("dns_cache.json", {})
    rows: list[dict[str, Any]] = []
    if isinstance(data, dict) and isinstance(data.get("entries"), list):
        rows = [row for row in data["entries"] if isinstance(row, dict)]
    elif isinstance(data, list):
        rows = [row for row in data if isinstance(row, dict)]
    events: list[NormalizedEvent] = []
    for index, row in enumerate(rows, 1):
        domain = row.get("Name") or row.get("Entry") or row.get("name") or row.get("entry")
        answer = row.get("Data") or row.get("data")
        events.append(
            _make_event(
                bundle,
                category="dns_cache",
                source="dns_cache.json",
                event_id="dns_cache",
                timestamp=bundle.host_summary.get("collection_started_utc"),
                domain=str(domain) if domain else None,
                summary=f"DNS cache entry {domain} -> {answer}",
                raw_ref=f"{bundle.source_path.name}/dns_cache.json:{index}",
                raw=row,
            )
        )
    return events


def _wmi_persistence_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    data = bundle.artefacts.get("wmi_persistence.json", {})
    rows: list[tuple[str, dict[str, Any]]] = []
    if isinstance(data, dict):
        for key in ["event_filters", "event_consumers", "filter_to_consumer_bindings"]:
            value = data.get(key)
            if isinstance(value, list):
                rows.extend((key, row) for row in value if isinstance(row, dict))
    events: list[NormalizedEvent] = []
    for index, (kind, row) in enumerate(rows, 1):
        command = row.get("CommandLineTemplate") or row.get("command_line_template") or row.get("ScriptText")
        path = row.get("ExecutablePath") or row.get("executable_path") or command
        name = row.get("Name") or row.get("name") or kind
        events.append(
            _make_event(
                bundle,
                category="wmi_persistence",
                source="wmi_persistence.json",
                event_id=kind,
                timestamp=bundle.host_summary.get("collection_started_utc"),
                process=basename_windows(str(path) if path else None),
                path=str(path) if path else None,
                command_line=str(command) if command else None,
                summary=f"WMI persistence metadata {kind}: {name}",
                raw_ref=f"{bundle.source_path.name}/wmi_persistence.json:{index}",
                raw={"kind": kind, **row},
                tags=["persistence"],
            )
        )
    return events


def _prefetch_to_events(bundle: EvidenceBundle) -> list[NormalizedEvent]:
    data = bundle.artefacts.get("prefetch_metadata.json", {})
    rows: list[dict[str, Any]] = []
    if isinstance(data, dict) and isinstance(data.get("entries"), list):
        rows = [row for row in data["entries"] if isinstance(row, dict)]
    events: list[NormalizedEvent] = []
    for index, row in enumerate(rows, 1):
        name = row.get("Name") or row.get("name")
        events.append(
            _make_event(
                bundle,
                category="file_observation",
                source="prefetch_metadata.json",
                event_id="prefetch_metadata",
                timestamp=row.get("LastWriteTimeUtc") or row.get("last_write_time_utc") or bundle.host_summary.get("collection_started_utc"),
                process=basename_windows(str(name) if name else None),
                path=str(name) if name else None,
                summary=f"Prefetch metadata observed for {name}",
                raw_ref=f"{bundle.source_path.name}/prefetch_metadata.json:{index}",
                raw=row,
            )
        )
    return events


def _artifact_rows(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [row for row in value if isinstance(row, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def _make_event(
    bundle: EvidenceBundle,
    *,
    category: str,
    source: str,
    event_id: int | str,
    timestamp: str | None,
    summary: str,
    raw_ref: str,
    raw: dict[str, Any],
    process: str | None = None,
    path: str | None = None,
    command_line: str | None = None,
    remote_ip: str | None = None,
    remote_port: int | str | None = None,
    domain: str | None = None,
    file_hash: str | None = None,
    registry_key: str | None = None,
    tags: list[str] | None = None,
) -> NormalizedEvent:
    uid = stable_sha256(
        {
            "timestamp": timestamp,
            "host": bundle.hostname,
            "source": source,
            "event_id": event_id,
            "raw_ref": raw_ref,
            "raw": raw,
        }
    )
    return NormalizedEvent(
        event_uid=uid,
        timestamp_utc=timestamp,
        host=bundle.hostname,
        source=source,
        event_id=event_id,
        category=category,
        process=process,
        path=path,
        command_line_redacted=redact_command_line(command_line),
        remote_ip=remote_ip,
        remote_port=remote_port,
        domain=domain,
        file_hash=file_hash,
        registry_key=registry_key,
        summary=truncate(summary, 1000),
        mitre_candidates=_mitre_candidates(category, path, command_line),
        raw_ref=raw_ref,
        raw=raw,
        tags=tags or [],
    )


def _category_for_event(source: Any, event_id: int | None) -> str:
    source_text = str(source or "").lower()
    if event_id in PROCESS_EVENT_IDS:
        return "process_execution"
    if event_id in LOGON_EVENT_IDS:
        return "logon"
    if event_id in SCHEDULED_TASK_EVENT_IDS:
        return "scheduled_task"
    if event_id in SERVICE_EVENT_IDS:
        return "service_persistence"
    if event_id in USER_EVENT_IDS:
        return "account_change"
    if event_id in FILE_SHARE_EVENT_IDS:
        return "file_share_access"
    if event_id in DEFENDER_EVENT_IDS:
        return "malware_detection" if event_id in {1116, 1117} else "defender_config_change"
    if event_id in LOG_CLEAR_EVENT_IDS:
        return "log_cleared"
    if event_id in SYSMON_NET_EVENT_IDS and "sysmon" in source_text:
        return "network_connection"
    if event_id in SYSMON_DNS_EVENT_IDS and "sysmon" in source_text:
        return "dns_query"
    if event_id in SYSMON_PROCESS_ACCESS_EVENT_IDS and "sysmon" in source_text:
        return "process_access"
    if event_id in WMI_EVENT_IDS:
        return "wmi_persistence"
    return "windows_event"


def _first_field(fields: dict[str, Any], keys: list[str]) -> Any:
    lower_map = {str(key).lower(): value for key, value in fields.items()}
    for key in keys:
        if key in fields and fields[key] not in (None, ""):
            return fields[key]
        if key.lower() in lower_map and lower_map[key.lower()] not in (None, ""):
            return lower_map[key.lower()]
    return None


def _extract_hash(value: Any) -> str | None:
    if not value:
        return None
    text = str(value)
    import re

    match = re.search(r"\b[a-fA-F0-9]{64}\b", text)
    return match.group(0).lower() if match else None


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _summary_for_event(category: str, row: dict[str, Any], fields: dict[str, Any]) -> str:
    if category == "process_execution":
        return f"Process execution: {_first_field(fields, ['NewProcessName', 'Image', 'ProcessName'])}"
    if category == "logon":
        return f"Logon event {row.get('event_id')} for {row.get('user') or _first_field(fields, ['TargetUserName'])}"
    if category == "scheduled_task":
        return f"Scheduled task event {row.get('event_id')}"
    if category == "malware_detection":
        return f"Defender event {row.get('event_id')}: {truncate(row.get('message_excerpt'), 200)}"
    if category == "file_share_access":
        return f"File share access: {_first_field(fields, ['ShareName', 'RelativeTargetName'])}"
    return truncate(row.get("message_excerpt") or f"Windows event {row.get('event_id')}", 500)


def _mitre_candidates(category: str, path: Any, command_line: Any) -> list[str]:
    command = str(command_line or "").lower()
    proc = basename_windows(str(path) if path else None) or ""
    candidates: set[str] = set()
    if category == "process_execution":
        candidates.add("T1059")
        if "powershell" in proc or "powershell" in command:
            candidates.add("T1059.001")
    if category == "scheduled_task":
        candidates.add("T1053")
    if category in {"registry_persistence", "startup_item", "autorun"}:
        candidates.add("T1547")
    if category == "service_persistence":
        candidates.add("T1543")
    if category in {"network_connection", "dns_query"}:
        candidates.add("T1071")
    if category == "process_access":
        candidates.add("T1003")
    return sorted(candidates)


def _tags_for_event(category: str, fields: dict[str, Any], command_line: Any, process_path: Any) -> list[str]:
    tags: list[str] = []
    command = str(command_line or "").lower()
    path = normalize_path_text(str(process_path or ""))
    if "encodedcommand" in command or " -enc " in command or " /enc " in command:
        tags.append("encoded_powershell")
    if any(token in path for token in ["\\downloads\\", "\\temp\\", "\\appdata\\", "\\desktop\\", "\\startup\\"]):
        tags.append("user_writable_path")
    if category in {"scheduled_task", "service_persistence", "registry_persistence"}:
        tags.append("persistence")
    return tags
