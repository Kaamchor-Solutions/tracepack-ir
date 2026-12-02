"""Offline cloud audit export importers for BEC-oriented triage."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any

from .models import Finding, NormalizedEvent
from .utils import stable_sha256, truncate


CLOUD_EXPORT_DIR = "cloud_exports"

EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+\-']+@[A-Z0-9.\-]+\.[A-Z]{2,}\b")
PAYMENT_KEYWORDS = {
    "ach",
    "bank",
    "beneficiary",
    "escrow",
    "funds",
    "iban",
    "invoice",
    "payment",
    "remit",
    "retainer",
    "routing",
    "settlement",
    "swift",
    "trust account",
    "wire",
}
MAILBOX_PERSISTENCE_OPERATIONS = {
    "add-mailboxpermission",
    "add-recipientpermission",
    "new-inboxrule",
    "remove-inboxrule",
    "set-inboxrule",
    "set-mailbox",
    "updateinboxrules",
}
MAIL_ACCESS_OPERATIONS = {"mailitemsaccessed", "messagebind", "sync"}
SEND_OPERATIONS = {"send", "sendas", "sendonbehalf", "messagesent"}
SHARING_OPERATIONS = {
    "addedtosecurelink",
    "anonymouslinkcreated",
    "anonymouslinkused",
    "securelinkcreated",
    "sharinginvitationaccepted",
    "sharinginvitationcreated",
    "sharingset",
}


def discover_cloud_export_files(input_path: Path) -> list[Path]:
    """Find supported cloud export files under cloud_exports folders."""

    root = input_path.resolve()
    if root.is_file() and _is_supported(root):
        return [root]
    if not root.exists() or not root.is_dir():
        return []

    export_dirs: list[Path] = []
    direct = root / CLOUD_EXPORT_DIR
    if direct.is_dir():
        export_dirs.append(direct)
    export_dirs.extend(path for path in root.rglob(CLOUD_EXPORT_DIR) if path.is_dir() and path != direct)

    files: list[Path] = []
    seen: set[Path] = set()
    for export_dir in export_dirs:
        for path in sorted(export_dir.rglob("*")):
            if path.is_file() and _is_supported(path) and path not in seen:
                files.append(path)
                seen.add(path)
    return files


def validate_cloud_exports(input_path: Path) -> tuple[list[str], list[str]]:
    """Validate that cloud export files are readable."""

    errors: list[str] = []
    warnings: list[str] = []
    files = discover_cloud_export_files(input_path)
    for path in files:
        try:
            rows = list(_iter_export_rows(path))
        except (OSError, UnicodeDecodeError, csv.Error, json.JSONDecodeError) as exc:
            errors.append(f"Cloud export {path} could not be parsed: {exc}")
            continue
        if not rows:
            warnings.append(f"Cloud export {path} contained no rows")
    return errors, warnings


def normalize_cloud_exports(input_path: Path) -> list[NormalizedEvent]:
    """Normalize Microsoft 365 or Google Workspace export rows into timeline events."""

    events: list[NormalizedEvent] = []
    for path in discover_cloud_export_files(input_path):
        platform = _platform_for_path(path)
        for row_number, row in _iter_export_rows(path):
            audit_data = _parse_audit_data(row)
            parsed = _parse_cloud_row(row, audit_data)
            category = _cloud_category(path, row, audit_data, parsed)
            timestamp = parsed.get("timestamp")
            actor = parsed.get("sender") or parsed.get("user")
            recipients = parsed.get("recipients") or []
            subject = parsed.get("subject")
            operation = parsed.get("operation")
            raw_ref = _raw_ref(input_path, path, row_number)
            raw = {
                "platform": platform,
                "row": row,
                "audit_data": audit_data,
                "parsed": parsed,
            }
            event_id = operation or parsed.get("message_id") or category
            uid = stable_sha256(
                {
                    "cloud_export": str(path),
                    "row_number": row_number,
                    "timestamp": timestamp,
                    "category": category,
                    "raw": raw,
                }
            )
            summary = _summary_for_cloud_event(category, actor, recipients, subject, operation)
            events.append(
                NormalizedEvent(
                    event_uid=uid,
                    timestamp_utc=timestamp,
                    host=platform,
                    source=f"cloud:{path.name}",
                    event_id=event_id,
                    category=category,
                    actor=actor,
                    remote_ip=parsed.get("client_ip"),
                    domain=_first_recipient_domain(recipients),
                    summary=summary,
                    raw_ref=raw_ref,
                    raw=raw,
                    tags=_risk_flags(parsed),
                )
            )
    events.sort(key=lambda event: (event.timestamp_utc or "", event.host, event.raw_ref))
    return events


def build_customer_exposure(events: list[NormalizedEvent]) -> dict[str, Any]:
    """Build customer exposure rows from outbound cloud email events."""

    rows: list[dict[str, str]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for event in events:
        if event.category != "cloud_email_message":
            continue
        parsed = event.raw.get("parsed") if isinstance(event.raw.get("parsed"), dict) else {}
        sender = str(parsed.get("sender") or "")
        subject = str(parsed.get("subject") or "")
        message_id = str(parsed.get("message_id") or "")
        direction = str(parsed.get("direction") or "").lower()
        if direction and not any(token in direction for token in ["sent", "outbound", "smtp_out", "mixed"]):
            continue
        for recipient in parsed.get("recipients") or []:
            recipient = str(recipient).lower()
            if not recipient or not _is_external_recipient(sender, recipient):
                continue
            flags = _risk_flags(parsed)
            key = (sender.lower(), recipient, str(parsed.get("timestamp") or ""), message_id)
            if key in seen:
                continue
            seen.add(key)
            confidence = "likely" if _has_payment_language(parsed) else "needs_review"
            rows.append(
                {
                    "message_timestamp_utc": str(parsed.get("timestamp") or ""),
                    "compromised_account": sender,
                    "external_recipient": recipient,
                    "recipient_domain": _domain(recipient) or "",
                    "subject": subject,
                    "message_id": message_id,
                    "delivery_status": str(parsed.get("status") or ""),
                    "risk_flags": ";".join(flags),
                    "confidence": confidence,
                    "evidence_event_id": event.event_uid,
                    "evidence_ref": event.raw_ref,
                    "source_platform": str(event.raw.get("platform") or event.host),
                    "notes": _exposure_note(parsed),
                }
            )
    rows.sort(key=lambda row: (row["message_timestamp_utc"], row["compromised_account"], row["external_recipient"]))
    payment_rows = [row for row in rows if "payment_language" in row["risk_flags"]]
    accounts = sorted({row["compromised_account"] for row in rows if row["compromised_account"]})
    return {
        "summary": {
            "external_recipient_count": len({row["external_recipient"] for row in rows}),
            "message_row_count": len(rows),
            "payment_themed_row_count": len(payment_rows),
            "compromised_accounts": accounts,
        },
        "rows": rows,
    }


def detect_cloud_findings(events: list[NormalizedEvent], exposure: dict[str, Any]) -> list[Finding]:
    """Create BEC-focused findings from normalized cloud exports."""

    findings: list[Finding] = []
    exposure_rows = list(exposure.get("rows") or [])
    payment_rows = [row for row in exposure_rows if "payment_language" in row.get("risk_flags", "")]
    if exposure_rows:
        evidence_ids = _event_ids_from_rows(exposure_rows if not payment_rows else payment_rows)
        accounts = sorted({row["compromised_account"] for row in exposure_rows if row.get("compromised_account")})
        recipients = {row["external_recipient"] for row in exposure_rows if row.get("external_recipient")}
        title = "Potential customer exposure from outbound cloud email"
        severity = "high" if payment_rows else "medium"
        claim = (
            f"{len(recipients)} external recipient(s) were observed in outbound cloud email from "
            f"{len(accounts) or 'unknown'} account(s); {len(payment_rows)} row(s) contained payment or invoice language."
        )
        findings.append(
            _cloud_finding(
                title=title,
                severity=severity,
                confidence="medium",
                category="data_access_or_exfiltration_risk",
                affected_account=accounts[0] if len(accounts) == 1 else None,
                events=[event for event in events if event.event_uid in evidence_ids],
                claim=claim,
                recommended_action=(
                    "Review customer_exposure.csv with the incident lead, confirm which messages were fraudulent, "
                    "and notify affected customers through a verified non-email channel."
                ),
                source_rule="CLOUD-BEC-CUSTOMER-EXPOSURE",
                limitations=[
                    "Message trace rows show observed mail flow, but message content and customer impact require human confirmation."
                ],
            )
        )

    persistence_events = [
        event
        for event in events
        if event.category == "cloud_mailbox_persistence"
    ]
    if persistence_events:
        findings.append(
            _cloud_finding(
                title="Mailbox rule, forwarding, or permission change in cloud audit logs",
                severity="high",
                confidence="medium",
                category="persistence",
                affected_account=_single_actor(persistence_events),
                events=persistence_events[:10],
                claim=(
                    f"{len(persistence_events)} mailbox rule, forwarding, or permission change event(s) were imported "
                    "from cloud audit logs."
                ),
                recommended_action=(
                    "Have the IT administrator preserve current mailbox rules, forwarding, delegates, and send-as permissions, "
                    "then remove unauthorized settings after evidence preservation."
                ),
                source_rule="CLOUD-MAILBOX-PERSISTENCE",
                limitations=["Mailbox rule changes can be legitimate; compare timestamps and actors with approved administration."],
            )
        )
    return findings


def _cloud_finding(
    *,
    title: str,
    severity: str,
    confidence: str,
    category: str,
    affected_account: str | None,
    events: list[NormalizedEvent],
    claim: str,
    recommended_action: str,
    source_rule: str,
    limitations: list[str],
) -> Finding:
    evidence = events[:10]
    timestamps = sorted(event.timestamp_utc for event in evidence if event.timestamp_utc)
    hosts = sorted({event.host for event in evidence})
    finding_id = stable_sha256({"rule": source_rule, "evidence": [event.event_uid for event in evidence], "claim": claim})[:16]
    return Finding(
        finding_id=f"F-{finding_id}",
        title=title,
        severity=severity,
        confidence=confidence,
        category=category,
        mitre_attack=[],
        host=hosts[0] if len(hosts) == 1 else "cloud",
        affected_account=affected_account,
        first_seen_utc=timestamps[0] if timestamps else None,
        last_seen_utc=timestamps[-1] if timestamps else None,
        claim=truncate(claim, 1200),
        evidence_event_ids=[event.event_uid for event in evidence],
        evidence_summary=[truncate(f"{event.timestamp_utc or 'unknown time'} | {event.host} | {event.summary}", 1200) for event in evidence],
        recommended_action=recommended_action,
        limitations=limitations,
        source_rule=source_rule,
    )


def _iter_export_rows(path: Path) -> list[tuple[int, dict[str, Any]]]:
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return _read_csv(path)
    if suffix == ".jsonl":
        rows: list[tuple[int, dict[str, Any]]] = []
        with path.open("r", encoding="utf-8-sig") as handle:
            for line_number, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                value = json.loads(line)
                if isinstance(value, dict):
                    rows.append((line_number, value))
        return rows
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(value, list):
        return [(index, row) for index, row in enumerate(value, 1) if isinstance(row, dict)]
    if isinstance(value, dict):
        for key in ["value", "records", "rows", "events"]:
            if isinstance(value.get(key), list):
                return [(index, row) for index, row in enumerate(value[key], 1) if isinstance(row, dict)]
        return [(1, value)]
    return []


def _read_csv(path: Path) -> list[tuple[int, dict[str, Any]]]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            return []
        return [
            (line_number, {str(key or "").strip(): value for key, value in row.items()})
            for line_number, row in enumerate(reader, 2)
        ]


def _parse_audit_data(row: dict[str, Any]) -> dict[str, Any]:
    value = _get(row, ["AuditData", "audit_data", "auditData"])
    if not value:
        return {}
    if isinstance(value, dict):
        return value
    text = str(value).strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _parse_cloud_row(row: dict[str, Any], audit_data: dict[str, Any]) -> dict[str, Any]:
    sender = _first_non_empty(
        _get(row, ["Sender Address", "Sender", "sender_address", "From", "From (Header address)", "UserId", "UserIds", "UserPrincipalName", "Mailbox"]),
        _get(audit_data, ["Sender", "SenderAddress", "UserId", "User"]),
    )
    recipient_value = _first_non_empty(
        _get(row, ["Recipient Address", "Recipient address", "recipient_address", "Recipient", "Recipients", "To"]),
        _get(audit_data, ["Recipients", "Recipient", "DestinationUser", "TargetUserOrGroupName"]),
    )
    subject = _first_non_empty(
        _get(row, ["Subject", "Message subject", "message_subject", "MessageSubject"]),
        _get(audit_data, ["Subject", "ItemSubject", "MessageSubject"]),
    )
    operation = _first_non_empty(
        _get(row, ["Operation", "Operations", "Activity", "Event name", "EventName"]),
        _get(audit_data, ["Operation", "OperationName", "Activity"]),
    )
    return {
        "timestamp": _normalize_timestamp(
            _first_non_empty(
                _get(row, ["Received", "Start date", "Event date", "Date", "CreationDate", "TimeGenerated", "Timestamp", "origin_timestamp"]),
                _get(audit_data, ["CreationTime", "CreationDate", "Timestamp"]),
            )
        ),
        "sender": _first_email(sender) or str(sender or ""),
        "recipients": _extract_emails(recipient_value),
        "subject": str(subject or ""),
        "message_id": str(
            _first_non_empty(
                _get(row, ["Message ID", "Message Id", "MessageId", "InternetMessageId", "Network Message ID", "MessageTraceId"]),
                _get(audit_data, ["InternetMessageId", "MessageId", "NetworkMessageId"]),
            )
            or ""
        ),
        "status": str(_first_non_empty(_get(row, ["Status", "Delivery status", "Recipient status"]), _get(audit_data, ["Status"])) or ""),
        "direction": str(_first_non_empty(_get(row, ["Direction", "direction", "Event target"]), _get(audit_data, ["Direction"])) or ""),
        "operation": str(operation or ""),
        "client_ip": str(
            _first_non_empty(
                _get(row, ["ClientIP", "Client IP", "IP address", "IPAddress", "OriginalClientIP", "From IP", "Source IP"]),
                _get(audit_data, ["ClientIP", "ClientIPAddress", "IPAddress", "ActorIpAddress"]),
            )
            or ""
        ),
        "reply_to": _first_email(_first_non_empty(_get(row, ["Reply-To", "ReplyTo", "Reply To"]), _get(audit_data, ["ReplyTo"]))),
    }


def _cloud_category(path: Path, row: dict[str, Any], audit_data: dict[str, Any], parsed: dict[str, Any]) -> str:
    name = path.name.lower()
    operation = str(parsed.get("operation") or "").lower()
    if any(
        token in name
        for token in [
            "delegate",
            "forwarding",
            "inbox_rule",
            "inboxrule",
            "mailbox_permission",
            "recipient_permission",
            "send_as",
        ]
    ):
        return "cloud_mailbox_persistence"
    if operation in MAILBOX_PERSISTENCE_OPERATIONS or "inboxrule" in operation or "forward" in operation:
        return "cloud_mailbox_persistence"
    if operation in MAIL_ACCESS_OPERATIONS:
        return "cloud_mailbox_access"
    if operation in SHARING_OPERATIONS or "sharepoint" in name or "onedrive" in name:
        return "cloud_file_sharing"
    if operation in SEND_OPERATIONS:
        return "cloud_email_message"
    if parsed.get("sender") and parsed.get("recipients"):
        return "cloud_email_message"
    if any(token in name for token in ["message_trace", "messagetrace", "email_log", "gmail"]):
        return "cloud_email_message"
    if any(key.lower() in {"appid", "conditionalaccessstatus", "riskstate", "userprincipalname"} for key in row):
        return "cloud_identity_signin"
    return "cloud_audit"


def _summary_for_cloud_event(
    category: str,
    actor: str | None,
    recipients: list[str],
    subject: str | None,
    operation: str | None,
) -> str:
    if category == "cloud_email_message":
        recips = ", ".join(recipients[:3]) or "unknown recipients"
        return truncate(f"Cloud email from {actor or 'unknown sender'} to {recips}; subject={subject or '<none>'}", 800)
    if category == "cloud_mailbox_persistence":
        return truncate(f"Cloud mailbox persistence-related operation {operation or '<unknown>'} by {actor or 'unknown actor'}", 800)
    if category == "cloud_mailbox_access":
        return truncate(f"Cloud mailbox access operation {operation or '<unknown>'} by {actor or 'unknown actor'}", 800)
    if category == "cloud_file_sharing":
        return truncate(f"Cloud file sharing operation {operation or '<unknown>'} by {actor or 'unknown actor'}", 800)
    return truncate(f"Cloud audit operation {operation or '<unknown>'} by {actor or 'unknown actor'}", 800)


def _risk_flags(parsed: dict[str, Any]) -> list[str]:
    flags: list[str] = []
    if parsed.get("recipients"):
        flags.append("external_recipient_candidate")
    if _has_payment_language(parsed):
        flags.append("payment_language")
    reply_to = parsed.get("reply_to")
    sender = parsed.get("sender")
    if reply_to and sender and _domain(reply_to) != _domain(sender):
        flags.append("reply_to_domain_mismatch")
    operation = str(parsed.get("operation") or "").lower()
    if operation in MAILBOX_PERSISTENCE_OPERATIONS or "forward" in operation:
        flags.append("mailbox_persistence")
    return flags


def _has_payment_language(parsed: dict[str, Any]) -> bool:
    haystack = f"{parsed.get('subject') or ''} {parsed.get('status') or ''}".lower()
    return any(keyword in haystack for keyword in PAYMENT_KEYWORDS)


def _exposure_note(parsed: dict[str, Any]) -> str:
    notes: list[str] = []
    if _has_payment_language(parsed):
        notes.append("Subject/status contains payment, invoice, wire, bank, or legal funds language.")
    if parsed.get("reply_to") and parsed.get("sender") and _domain(parsed["reply_to"]) != _domain(parsed["sender"]):
        notes.append("Reply-To domain differs from sender domain.")
    return " ".join(notes)


def _event_ids_from_rows(rows: list[dict[str, str]]) -> set[str]:
    return {row["evidence_event_id"] for row in rows if row.get("evidence_event_id")}


def _single_actor(events: list[NormalizedEvent]) -> str | None:
    actors = sorted({event.actor for event in events if event.actor})
    return actors[0] if len(actors) == 1 else None


def _platform_for_path(path: Path) -> str:
    name = path.name.lower()
    if any(token in name for token in ["gmail", "google", "workspace", "email_log"]):
        return "Google Workspace"
    if any(token in name for token in ["m365", "o365", "purview", "entra", "exchange", "messagetrace", "message_trace"]):
        return "Microsoft 365"
    return "Cloud Audit Export"


def _raw_ref(root: Path, path: Path, row_number: int) -> str:
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = path.name
    return f"{rel}:{row_number}"


def _is_supported(path: Path) -> bool:
    return path.suffix.lower() in {".csv", ".json", ".jsonl"}


def _get(mapping: dict[str, Any], aliases: list[str]) -> Any:
    if not mapping:
        return None
    normalized = {_normalize_key(key): value for key, value in mapping.items()}
    for alias in aliases:
        value = normalized.get(_normalize_key(alias))
        if value not in (None, ""):
            return value
    return None


def _normalize_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key or "").lower())


def _first_non_empty(*values: Any) -> Any:
    for value in values:
        if value not in (None, "", [], {}):
            return value
    return None


def _extract_emails(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, list):
        emails: list[str] = []
        for item in value:
            emails.extend(_extract_emails(item))
        return _dedupe(emails)
    text = str(value)
    matches = EMAIL_RE.findall(text)
    if matches:
        return _dedupe(match.lower() for match in matches)
    parts = re.split(r"[;,]\s*|\s+", text)
    return _dedupe(part.lower() for part in parts if "@" in part)


def _first_email(value: Any) -> str | None:
    emails = _extract_emails(value)
    return emails[0] if emails else None


def _dedupe(values: Any) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = str(value).strip().lower()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result


def _domain(email: str | None) -> str | None:
    if not email or "@" not in str(email):
        return None
    return str(email).rsplit("@", 1)[-1].strip(" >").lower()


def _first_recipient_domain(recipients: list[str]) -> str | None:
    for recipient in recipients:
        domain = _domain(recipient)
        if domain:
            return domain
    return None


def _is_external_recipient(sender: str, recipient: str) -> bool:
    sender_domain = _domain(sender)
    recipient_domain = _domain(recipient)
    if not recipient_domain:
        return False
    if not sender_domain:
        return True
    return sender_domain != recipient_domain


def _normalize_timestamp(value: Any) -> str | None:
    if value in (None, ""):
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z") or "+" in text[-6:]:
        return text
    return text.replace(" UTC", "Z")
