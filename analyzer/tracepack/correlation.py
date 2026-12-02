"""Build the incident story and final report data."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from . import TOOL_NAME, __version__
from .models import EvidenceBundle, Finding, NormalizedEvent
from .utils import utc_now


SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
CONFIDENCE_ORDER = ["low", "medium", "high"]


PHASES = [
    "initial_access",
    "execution",
    "persistence",
    "privilege_or_credential_risk",
    "lateral_movement",
    "data_access_or_exfiltration_risk",
    "impact",
    "evidence_gaps",
]


def build_report_data(
    case_id: str,
    bundles: list[EvidenceBundle],
    timeline: list[NormalizedEvent],
    findings: list[Finding],
    customer_exposure: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the report dictionary written to final_report.json."""

    customer_exposure = customer_exposure or {"summary": {}, "rows": []}
    attack_story = build_attack_story(findings)
    overall_severity = _max_rank([finding.severity for finding in findings], SEVERITY_ORDER) or "info"
    overall_confidence = _max_rank([finding.confidence for finding in findings], CONFIDENCE_ORDER) or "low"
    hosts = sorted({bundle.hostname for bundle in bundles})
    profiles = sorted(
        {
            str(profile)
            for bundle in bundles
            for profile in (bundle.host_summary.get("profiles") or [bundle.host_summary.get("profile") or "unknown"])
        }
    )
    first_event = next((event for event in timeline if event.timestamp_utc and event.category != "collection_summary"), None)
    likely_host = _likely_initial_host(findings)
    likely_user = _likely_initial_user(findings)
    iocs = collect_iocs(timeline)
    recommended_actions = build_recommended_actions(findings)
    limitations = build_limitations(findings, bundles)
    assessment = build_assessment(findings, bundles)
    timeline_excerpt = [event.to_dict() for event in timeline[:100]]
    affected_accounts = sorted({finding.affected_account for finding in findings if finding.affected_account})
    has_cloud_exports = any(str(event.source).startswith("cloud:") for event in timeline)
    has_customer_exposure = bool(customer_exposure.get("rows"))

    plain_summary = _plain_summary(findings, likely_host, likely_user, overall_severity)
    return {
        "schema_version": "1.0",
        "case_id": case_id,
        "generated_at_utc": utc_now(),
        "tool": {"name": TOOL_NAME, "version": __version__},
        "scope": {
            "hosts_examined": hosts,
            "evidence_bundles": [str(bundle.source_path) for bundle in bundles],
            "collection_profiles": profiles,
            "known_exclusions": [
                "No full legal/client documents collected by default.",
                "No memory dumps, credential dumps, or malware execution.",
                "No cloud uploads or external lookups.",
                "Cloud evidence is analyzed only when administrator-exported cloud audit files are supplied under cloud_exports.",
            ],
        },
        "executive_summary": {
            "incident_type": "suspected business email compromise / payment fraud" if has_customer_exposure else "suspected phishing-delivered malware",
            "overall_severity": overall_severity,
            "overall_confidence": overall_confidence,
            "first_observed_activity_utc": first_event.timestamp_utc if first_event else None,
            "likely_initial_host": likely_host,
            "likely_initial_user": likely_user,
            "current_status": "unknown / active indicators not assessed / persistence may be present",
            "plain_english_summary": plain_summary,
        },
        "attack_story": attack_story,
        "assessment": assessment,
        "findings": [finding.to_dict() for finding in findings],
        "timeline_excerpt": timeline_excerpt,
        "affected_assets": hosts,
        "affected_accounts": affected_accounts,
        "customer_exposure": customer_exposure,
        "ioc_summary": iocs,
        "recommended_actions": recommended_actions,
        "limitations": limitations,
        "chain_of_custody_ref": "chain_of_custody.json",
    }


def build_attack_story(findings: list[Finding]) -> dict[str, list[str]]:
    """Group finding claims into incident story phases."""

    story: dict[str, list[str]] = {phase: [] for phase in PHASES}
    category_to_phase = {
        "initial_access": "initial_access",
        "execution": "execution",
        "persistence": "persistence",
        "privilege_or_credential_risk": "privilege_or_credential_risk",
        "lateral_movement": "lateral_movement",
        "data_access_or_exfiltration_risk": "data_access_or_exfiltration_risk",
        "impact": "impact",
        "evidence_gaps": "evidence_gaps",
    }
    for finding in findings:
        phase = category_to_phase.get(finding.category, "execution")
        story.setdefault(phase, []).append(f"{finding.title}: {finding.claim}")
    return story


def build_assessment(findings: list[Finding], bundles: list[EvidenceBundle]) -> dict[str, list[str]]:
    """Separate confirmed, likely, and unknown statements for business readers."""

    confirmed: list[str] = []
    likely: list[str] = []
    unknown: list[str] = [
        "TracePack IR cannot prove that a system is clean from the supplied evidence alone.",
        "Whether data left the environment is unknown unless supported by file server, proxy, firewall, VPN, or cloud audit logs.",
    ]
    for finding in findings:
        line = f"{finding.title}: {finding.claim}"
        if finding.confidence == "high":
            confirmed.append(line)
        elif finding.confidence == "medium":
            likely.append(line)
    if any(finding.category == "evidence_gaps" for finding in findings):
        unknown.append("Evidence gaps were detected; conclusions for affected hosts should be treated as incomplete.")
    if any(bundle.validation_errors for bundle in bundles):
        unknown.append("One or more evidence bundles had validation errors that require responder review.")
    return {
        "confirmed": _unique(confirmed[:10]),
        "likely": _unique(likely[:10]),
        "unknown": _unique(unknown),
    }


def collect_iocs(timeline: list[NormalizedEvent]) -> dict[str, list[str]]:
    """Collect hashes, domains, IPs, paths, and commands from timeline events."""

    hashes = sorted({event.file_hash for event in timeline if event.file_hash})
    domains = sorted({event.domain for event in timeline if event.domain})
    ips = sorted({event.remote_ip for event in timeline if event.remote_ip and event.remote_ip not in {"-", "::1", "127.0.0.1"}})
    paths = sorted({event.path for event in timeline if event.path})
    commands = sorted({event.command_line_redacted for event in timeline if event.command_line_redacted})
    return {
        "hashes": hashes[:100],
        "domains": domains[:100],
        "ips": ips[:100],
        "paths": paths[:100],
        "commands": commands[:100],
    }


def build_recommended_actions(findings: list[Finding]) -> dict[str, list[str]]:
    """Build a pragmatic report-only action list."""

    immediate = [
        "Preserve the collected evidence and keep a copy of the chain-of-custody file.",
        "Have an authorized responder review high and critical findings before making business decisions.",
    ]
    if any(finding.category == "persistence" for finding in findings):
        immediate.append("Treat hosts with persistence indicators as high priority for containment by the client's incident lead.")
    if any(finding.category == "privilege_or_credential_risk" for finding in findings):
        immediate.append("Review affected account sign-ins and reset credentials through normal administrative processes if authorized.")
    if any(finding.category == "data_access_or_exfiltration_risk" for finding in findings):
        immediate.append("Preserve file server, firewall, VPN, and proxy logs before retention windows expire.")
    if any(finding.source_rule == "CLOUD-BEC-CUSTOMER-EXPOSURE" for finding in findings):
        immediate.append("Use customer_exposure.csv to confirm affected external recipients and notify them through a verified non-email channel.")
    if any(finding.source_rule == "CLOUD-MAILBOX-PERSISTENCE" for finding in findings):
        immediate.append("Preserve and review mailbox forwarding, inbox rules, delegates, and send-as permissions before cleanup.")

    return {
        "immediate": _unique(immediate),
        "next_24_hours": _unique(
            [
                finding.recommended_action
                for finding in findings
                if finding.severity in {"critical", "high", "medium"}
            ][:12]
        ),
        "recovery": [
            "Rebuild or reimage affected systems only after evidence preservation and human review.",
            "Validate backups before restoration and check for the same indicators in backup snapshots where appropriate.",
        ],
        "longer_term": [
            "Enable process command-line logging, PowerShell logging, Defender logging, and Sysmon where approved.",
            "Review phishing-resistant MFA and least-privilege controls for affected accounts.",
        ],
    }


def build_limitations(findings: list[Finding], bundles: list[EvidenceBundle]) -> list[str]:
    """Return limitations for the report."""

    limitations = [
        "TracePack IR is report-only. It does not remediate, delete, quarantine, or clean systems.",
        "The analyzer only evaluates supplied evidence and cannot prove absence of compromise.",
        "Data exfiltration cannot be confirmed without supporting endpoint, file server, proxy, firewall, or cloud audit logs.",
        "Cloud conclusions are limited to administrator-exported files supplied to the analyzer; TracePack IR does not sign in to Microsoft 365, Google Workspace, or other cloud services.",
        "Destroyed, disabled, or missing logs cannot be reconstructed by this tool.",
        "This report is not legal advice and should be reviewed by authorized counsel or DFIR professionals for privileged matters.",
    ]
    if any(finding.category == "evidence_gaps" for finding in findings):
        limitations.append("Evidence gaps were detected and reduce confidence in conclusions for affected systems.")
    if not bundles:
        limitations.append("No evidence bundles were loaded.")
    return _unique(limitations)


def _plain_summary(findings: list[Finding], likely_host: str | None, likely_user: str | None, severity: str) -> str:
    high_count = sum(1 for finding in findings if finding.severity in {"critical", "high"})
    if not findings:
        return "No findings were generated from the supplied evidence. This does not prove the systems are clean."
    host_text = f" on {likely_host}" if likely_host else ""
    user_text = f" involving {likely_user}" if likely_user else ""
    return (
        f"TracePack IR found {len(findings)} evidence-backed findings, including {high_count} high or critical items"
        f"{host_text}{user_text}. Overall severity is {severity}. Human review is required before acting on the report."
    )


def _likely_initial_host(findings: list[Finding]) -> str | None:
    for finding in findings:
        if finding.category in {"initial_access", "execution"} and finding.host and finding.host != "multiple":
            return finding.host
    return None


def _likely_initial_user(findings: list[Finding]) -> str | None:
    for finding in findings:
        if finding.category in {"initial_access", "execution"} and finding.affected_account:
            return finding.affected_account
    return None


def _max_rank(values: list[str], order: list[str]) -> str | None:
    if not values:
        return None
    index = {value: idx for idx, value in enumerate(order)}
    return max(values, key=lambda value: index.get(value, -1))


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result
