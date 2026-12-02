"""Deterministic detection engine for TracePack IR."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from .models import EvidenceBundle, Finding, NormalizedEvent
from .utils import has_encoded_command, normalize_path_text, parse_utc, stable_sha256, truncate


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
USER_WRITABLE_MARKERS = [
    "\\users\\",
    "\\downloads\\",
    "\\desktop\\",
    "\\appdata\\",
    "\\temp\\",
    "\\programdata\\",
    "\\public\\",
    "\\recycle.bin\\",
    "\\startup\\",
]
SCRIPT_INTERPRETERS = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
}


def load_rules(rules_dir: Path) -> list[dict[str, Any]]:
    """Load JSON rule definitions."""

    rules_path = rules_dir / "windows_triage_rules.json"
    if not rules_path.exists():
        return []
    data = json.loads(rules_path.read_text(encoding="utf-8"))
    rules = data.get("rules", data)
    return rules if isinstance(rules, list) else []


def detect_findings(
    timeline: list[NormalizedEvent],
    bundles: list[EvidenceBundle],
    rules_dir: Path,
) -> list[Finding]:
    """Run deterministic rules and correlation detectors."""

    rules = load_rules(rules_dir)
    findings: list[Finding] = []
    findings.extend(_run_json_rules(timeline, rules))
    findings.extend(_detect_failed_logons_then_success(timeline))
    findings.extend(_detect_multi_host_reuse(timeline))
    findings.extend(_detect_data_access_volume(timeline))
    findings.extend(_detect_evidence_gaps(timeline, bundles))
    _raise_confidence_for_multi_source_support(findings, timeline)
    return _dedupe_findings(findings)


def _run_json_rules(timeline: list[NormalizedEvent], rules: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    events_by_host: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in timeline:
        events_by_host[event.host].append(event)

    for rule in rules:
        logic = rule.get("logic") or {}
        matched = [event for event in timeline if _matches_logic(event.to_dict(), logic)]
        if not matched:
            continue
        grouped = _group_matches(matched, str(rule.get("group_by") or "host"))
        for group_events in grouped.values():
            if not group_events:
                continue
            limited = group_events[: int(rule.get("evidence_limit") or 10)]
            findings.append(_finding_from_rule(rule, limited))
    return findings


def _matches_logic(event: dict[str, Any], logic: dict[str, Any]) -> bool:
    if not logic:
        return False
    if "all" in logic:
        return all(_matches_logic(event, item) for item in logic["all"])
    if "any" in logic:
        return any(_matches_logic(event, item) for item in logic["any"])
    if "not" in logic:
        return not _matches_logic(event, logic["not"])

    field = logic.get("field")
    value = _get_field(event, field) if field else None
    if "equals" in logic:
        return str(value or "").lower() == str(logic["equals"]).lower()
    if "contains" in logic:
        needle = str(logic["contains"]).lower()
        if isinstance(value, list):
            return any(needle in str(item).lower() for item in value)
        return needle in str(value or "").lower()
    if "regex" in logic:
        return bool(re.search(str(logic["regex"]), str(value or "")))
    if "endswith" in logic:
        return str(value or "").lower().endswith(str(logic["endswith"]).lower())
    if "in" in logic:
        options = {str(item).lower() for item in logic["in"]}
        return str(value or "").lower() in options
    if "exists" in logic:
        exists = value not in (None, "", [], {})
        return exists is bool(logic["exists"])
    if "path_user_writable" in logic:
        return _is_user_writable_path(str(value or ""))
    return False


def _get_field(event: dict[str, Any], field: str | None) -> Any:
    if not field:
        return None
    current: Any = event
    for part in field.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return None
    return current


def _group_matches(events: list[NormalizedEvent], group_by: str) -> dict[str, list[NormalizedEvent]]:
    groups: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        if group_by == "host":
            key = event.host
        elif group_by == "hash":
            key = event.file_hash or event.event_uid
        elif group_by == "event":
            key = event.event_uid
        elif group_by == "host_actor":
            key = f"{event.host}:{event.actor or ''}"
        else:
            key = "all"
        groups[key].append(event)
    return groups


def _finding_from_rule(rule: dict[str, Any], events: list[NormalizedEvent]) -> Finding:
    first, last = _first_last(events)
    hosts = sorted({event.host for event in events})
    actors = sorted({event.actor for event in events if event.actor})
    host = hosts[0] if len(hosts) == 1 else "multiple"
    claim_template = str(rule.get("claim") or rule.get("description") or rule.get("name") or "Detection rule matched")
    claim = claim_template.format(
        host=host,
        event_count=len(events),
        first_seen=first or "unknown",
        last_seen=last or "unknown",
    )
    evidence_ids = [event.event_uid for event in events]
    finding_id = stable_sha256({"rule": rule.get("id"), "evidence": evidence_ids})[:16]
    return Finding(
        finding_id=f"F-{finding_id}",
        title=str(rule.get("name") or rule.get("id")),
        severity=str(rule.get("severity") or "medium"),
        confidence=str(rule.get("confidence_base") or "medium"),
        category=str(rule.get("category") or "execution"),
        mitre_attack=list(rule.get("mitre_attack") or []),
        host=host,
        affected_account=actors[0] if len(actors) == 1 else None,
        first_seen_utc=first,
        last_seen_utc=last,
        claim=truncate(claim, 1200),
        evidence_event_ids=evidence_ids,
        evidence_summary=[_evidence_line(event) for event in events],
        recommended_action=str(rule.get("recommended_action") or "Review this evidence with an authorized incident responder."),
        limitations=list(rule.get("limitations") or []),
        source_rule=str(rule.get("id") or ""),
    )


def _detect_failed_logons_then_success(timeline: list[NormalizedEvent]) -> list[Finding]:
    findings: list[Finding] = []
    groups: dict[tuple[str, str, str], list[NormalizedEvent]] = defaultdict(list)
    for event in timeline:
        if event.category != "logon" or event.event_id not in {4624, 4625}:
            continue
        raw_fields = event.raw.get("fields") if isinstance(event.raw.get("fields"), dict) else {}
        actor = event.actor or str(raw_fields.get("TargetUserName") or "unknown")
        remote_ip = event.remote_ip or str(raw_fields.get("IpAddress") or raw_fields.get("SourceNetworkAddress") or "")
        groups[(event.host, actor, remote_ip)].append(event)

    for (host, actor, remote_ip), events in groups.items():
        events.sort(key=lambda item: item.timestamp_utc or "")
        failures: list[NormalizedEvent] = []
        for event in events:
            if event.event_id == 4625:
                failures.append(event)
                continue
            if event.event_id == 4624 and len(failures) >= 3:
                evidence = (failures[-5:] + [event])[:10]
                first, last = _first_last(evidence)
                finding_id = stable_sha256({"rule": "WIN-AUTH-FAILED-THEN-SUCCESS", "evidence": [e.event_uid for e in evidence]})[:16]
                findings.append(
                    Finding(
                        finding_id=f"F-{finding_id}",
                        title="Multiple failed logons followed by success",
                        severity="medium",
                        confidence="medium",
                        category="privilege_or_credential_risk",
                        mitre_attack=["T1110", "T1021"],
                        host=host,
                        affected_account=actor,
                        first_seen_utc=first,
                        last_seen_utc=last,
                        claim=f"{len(failures)} failed logon events for {actor} were followed by a successful logon on {host}.",
                        evidence_event_ids=[e.event_uid for e in evidence],
                        evidence_summary=[_evidence_line(e) for e in evidence],
                        recommended_action="Validate the account owner, reset credentials if suspicious, and review remote access logs for the same source.",
                        limitations=["This pattern can also occur during legitimate password mistakes or lockout events."],
                        source_rule="WIN-AUTH-FAILED-THEN-SUCCESS",
                    )
                )
                break
    return findings


def _detect_multi_host_reuse(timeline: list[NormalizedEvent]) -> list[Finding]:
    by_hash: dict[str, list[NormalizedEvent]] = defaultdict(list)
    by_command: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in timeline:
        if event.file_hash and not event.file_hash.startswith("0" * 16):
            by_hash[event.file_hash.lower()].append(event)
        if event.command_line_redacted and event.category == "process_execution":
            command = event.command_line_redacted.lower()
            if any(token in command for token in ["<redacted>", "downloadstring", "invoke-", "compress-archive"]):
                by_command[command].append(event)

    findings: list[Finding] = []
    for value, events in list(by_hash.items()) + list(by_command.items()):
        hosts = {event.host for event in events}
        if len(hosts) < 2:
            continue
        evidence = events[:10]
        first, last = _first_last(evidence)
        is_hash = len(value) == 64 and re.fullmatch(r"[a-f0-9]{64}", value)
        title = "Same suspicious hash appears on multiple hosts" if is_hash else "Same suspicious command pattern appears on multiple hosts"
        finding_id = stable_sha256({"rule": "WIN-CORR-MULTIHOST", "value": value, "evidence": [e.event_uid for e in evidence]})[:16]
        findings.append(
            Finding(
                finding_id=f"F-{finding_id}",
                title=title,
                severity="high",
                confidence="medium",
                category="lateral_movement",
                mitre_attack=["T1021", "T1059"],
                host="multiple",
                affected_account=None,
                first_seen_utc=first,
                last_seen_utc=last,
                claim=f"The same {'hash' if is_hash else 'command pattern'} was observed across {len(hosts)} hosts.",
                evidence_event_ids=[e.event_uid for e in evidence],
                evidence_summary=[_evidence_line(e) for e in evidence],
                recommended_action="Search all in-scope hosts for the same indicator and confirm whether execution was authorized.",
                limitations=["Multi-host reuse indicates spread or repeated tooling, but does not by itself prove lateral movement."],
                source_rule="WIN-CORR-MULTIHOST",
            )
        )
    return findings


def _detect_data_access_volume(timeline: list[NormalizedEvent]) -> list[Finding]:
    groups: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for event in timeline:
        if event.category == "file_share_access":
            groups[(event.host, event.actor or "unknown")].append(event)
    findings: list[Finding] = []
    for (host, actor), events in groups.items():
        if len(events) < 5:
            continue
        evidence = events[:10]
        first, last = _first_last(evidence)
        finding_id = stable_sha256({"rule": "WIN-DATA-SHARE-VOLUME", "evidence": [e.event_uid for e in evidence]})[:16]
        findings.append(
            Finding(
                finding_id=f"F-{finding_id}",
                title="Elevated file share access volume",
                severity="medium",
                confidence="low",
                category="data_access_or_exfiltration_risk",
                mitre_attack=["T1039"],
                host=host,
                affected_account=actor if actor != "unknown" else None,
                first_seen_utc=first,
                last_seen_utc=last,
                claim=f"{len(events)} file share access events were observed for {actor} on {host}.",
                evidence_event_ids=[e.event_uid for e in evidence],
                evidence_summary=[_evidence_line(e) for e in evidence],
                recommended_action="Review whether the file access volume matches normal business activity and preserve related file server logs.",
                limitations=["Windows share audit events can be noisy and do not prove data exfiltration without supporting network or endpoint evidence."],
                source_rule="WIN-DATA-SHARE-VOLUME",
            )
        )
    return findings


def _detect_evidence_gaps(timeline: list[NormalizedEvent], bundles: list[EvidenceBundle]) -> list[Finding]:
    collection_events = {event.host: event for event in timeline if event.category == "collection_summary"}
    events_by_host: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in timeline:
        if event.category != "collection_summary":
            events_by_host[event.host].append(event)
    findings: list[Finding] = []
    for bundle in bundles:
        warnings = list(bundle.host_summary.get("warnings") or []) + bundle.validation_warnings
        manifest_files = {
            str(item.get("path") or "").lower()
            for item in bundle.manifest.get("files", [])
            if isinstance(item, dict)
        }
        missing = []
        if not any("sysmon" in item for item in manifest_files) and not any(
            str(event.source).lower() == "sysmon" for event in timeline if event.host == bundle.hostname
        ):
            missing.append("Sysmon evidence was not present.")
        if not any("security.evtx" in item or "event_summaries.jsonl" in item for item in manifest_files):
            missing.append("Security event log export or summaries were missing.")
        if bundle.validation_errors:
            missing.extend(bundle.validation_errors)
        if warnings:
            missing.extend(str(warning) for warning in warnings)
        host_events = events_by_host.get(bundle.hostname, [])
        if host_events and not any(event.category == "process_execution" and event.command_line_redacted for event in host_events):
            missing.append("No process command-line values were present in process execution summaries.")
        timestamps = sorted(parse_utc(event.timestamp_utc) for event in host_events if parse_utc(event.timestamp_utc))
        if len(timestamps) >= 2 and (timestamps[-1] - timestamps[0]).total_seconds() < 24 * 60 * 60:
            missing.append("Provided event summaries cover less than 24 hours of observed activity.")
        if not missing:
            continue
        evidence_event = collection_events.get(bundle.hostname)
        if not evidence_event:
            continue
        finding_id = stable_sha256({"rule": "WIN-EVIDENCE-GAP", "host": bundle.hostname, "missing": missing})[:16]
        findings.append(
            Finding(
                finding_id=f"F-{finding_id}",
                title="Evidence gap or missing log source",
                severity="info",
                confidence="high",
                category="evidence_gaps",
                mitre_attack=[],
                host=bundle.hostname,
                affected_account=None,
                first_seen_utc=evidence_event.timestamp_utc,
                last_seen_utc=evidence_event.timestamp_utc,
                claim=f"Evidence gaps were noted for {bundle.hostname}: {' '.join(missing[:4])}",
                evidence_event_ids=[evidence_event.event_uid],
                evidence_summary=[_evidence_line(evidence_event)],
                recommended_action="Document the missing evidence and avoid overclaiming conclusions that require the unavailable logs.",
                limitations=["A missing log source reduces confidence and may hide relevant activity."],
                source_rule="WIN-EVIDENCE-GAP",
            )
        )
    return findings


def _raise_confidence_for_multi_source_support(findings: list[Finding], timeline: list[NormalizedEvent]) -> None:
    """Raise confidence when the same hash is supported by multiple evidence categories."""

    events_by_uid = {event.event_uid: event for event in timeline}
    categories_by_hash: dict[str, set[str]] = defaultdict(set)
    for event in timeline:
        if event.file_hash:
            categories_by_hash[event.file_hash.lower()].add(event.category)

    for finding in findings:
        if finding.confidence == "high":
            continue
        hashes = {
            event.file_hash.lower()
            for event_id in finding.evidence_event_ids
            if (event := events_by_uid.get(event_id)) and event.file_hash
        }
        if any(len(categories_by_hash[value]) >= 2 for value in hashes):
            finding.confidence = "high"


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[str] = set()
    result: list[Finding] = []
    for finding in findings:
        if not finding.evidence_event_ids:
            continue
        key = f"{finding.source_rule}:{','.join(finding.evidence_event_ids)}"
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    result.sort(
        key=lambda item: (
            -SEVERITY_ORDER.get(item.severity, 0),
            item.first_seen_utc or "",
            item.title,
        )
    )
    return result


def _first_last(events: list[NormalizedEvent]) -> tuple[str | None, str | None]:
    timestamps = sorted(event.timestamp_utc for event in events if event.timestamp_utc)
    if not timestamps:
        return None, None
    return timestamps[0], timestamps[-1]


def _evidence_line(event: NormalizedEvent) -> str:
    pieces = [
        event.timestamp_utc or "unknown time",
        event.host,
        event.category,
        event.summary or event.raw_ref,
    ]
    if event.process:
        pieces.append(f"process={event.process}")
    if event.path:
        pieces.append(f"path={event.path}")
    if event.remote_ip:
        pieces.append(f"remote={event.remote_ip}:{event.remote_port or ''}")
    return truncate(" | ".join(str(piece) for piece in pieces if piece), 1200)


def _is_user_writable_path(path: str) -> bool:
    text = normalize_path_text(path)
    return any(marker in text for marker in USER_WRITABLE_MARKERS)


def path_is_user_writable(path: str | None) -> bool:
    """Public helper used by tests."""

    return _is_user_writable_path(path or "")
