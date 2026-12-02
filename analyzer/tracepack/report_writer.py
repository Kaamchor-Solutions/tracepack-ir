"""Report serialization for TracePack IR."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from .html_safe import escape
from .models import EvidenceBundle, Finding, NormalizedEvent
from .utils import sha256_file, write_json, write_jsonl


def write_outputs(
    output_dir: Path,
    report_data: dict[str, Any],
    timeline: list[NormalizedEvent],
    findings: list[Finding],
    bundles: list[EvidenceBundle],
) -> dict[str, Path]:
    """Write all required analysis outputs."""

    output_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "timeline": output_dir / "timeline.jsonl",
        "findings": output_dir / "findings.json",
        "report_json": output_dir / "final_report.json",
        "report_txt": output_dir / "final_report.txt",
        "report_html": output_dir / "final_report.html",
        "chain": output_dir / "chain_of_custody.json",
    }
    exposure_rows = list((report_data.get("customer_exposure") or {}).get("rows") or [])
    if exposure_rows:
        paths["customer_exposure_csv"] = output_dir / "customer_exposure.csv"
    write_jsonl(paths["timeline"], [event.to_dict() for event in timeline])
    write_json(paths["findings"], [finding.to_dict() for finding in findings])
    write_json(paths["report_json"], report_data)
    paths["report_txt"].write_text(render_text_report(report_data), encoding="utf-8", newline="\n")
    paths["report_html"].write_text(render_html_report(report_data), encoding="utf-8", newline="\n")
    if exposure_rows:
        _write_customer_exposure_csv(paths["customer_exposure_csv"], exposure_rows)
    write_json(paths["chain"], build_chain_of_custody(report_data, bundles, paths))
    return paths


def render_text_report(report: dict[str, Any]) -> str:
    """Render a plain-text business report."""

    summary = report.get("executive_summary", {})
    findings = report.get("findings", [])
    actions = report.get("recommended_actions", {})
    assessment = report.get("assessment", {})
    lines: list[str] = []
    lines.append("TracePack IR Final Report")
    lines.append("=" * 27)
    lines.append("")
    lines.append("Authorized-use, report-only software. TracePack IR does not clean, delete, quarantine, or remediate systems.")
    lines.append("")
    lines.append(f"Case ID: {report.get('case_id')}")
    lines.append(f"Generated UTC: {report.get('generated_at_utc')}")
    lines.append(f"Overall severity: {summary.get('overall_severity')}")
    lines.append(f"Overall confidence: {summary.get('overall_confidence')}")
    lines.append("")
    lines.append("Executive Summary")
    lines.append("-----------------")
    lines.append(str(summary.get("plain_english_summary") or "No executive summary available."))
    lines.append("")
    lines.append("Confirmed, Likely, and Unknown")
    lines.append("------------------------------")
    _append_assessment_list(lines, "Confirmed from supplied evidence", assessment.get("confirmed", []))
    _append_assessment_list(lines, "Likely or requires human confirmation", assessment.get("likely", []))
    _append_assessment_list(lines, "Unknown or not proven by this evidence", assessment.get("unknown", []))
    lines.append("")
    lines.append("Incident Overview")
    lines.append("-----------------")
    lines.append(f"Incident type: {summary.get('incident_type')}")
    lines.append(f"First observed activity UTC: {summary.get('first_observed_activity_utc')}")
    lines.append(f"Likely initial host: {summary.get('likely_initial_host')}")
    lines.append(f"Likely initial user: {summary.get('likely_initial_user')}")
    lines.append(f"Current risk status: {summary.get('current_status')}")
    lines.append("")
    lines.append("Systems Examined")
    lines.append("----------------")
    for host in report.get("scope", {}).get("hosts_examined", []):
        lines.append(f"- {host}")
    lines.append("")
    _append_story_section(lines, "Likely Initial Access Indicators", report, "initial_access")
    _append_story_section(lines, "Suspicious Execution", report, "execution")
    _append_story_section(lines, "Persistence Indicators", report, "persistence")
    _append_story_section(lines, "Credential-Risk Indicators", report, "privilege_or_credential_risk")
    _append_story_section(lines, "Lateral Movement Indicators", report, "lateral_movement")
    _append_story_section(lines, "Data-Access or Exfiltration Indicators", report, "data_access_or_exfiltration_risk")
    _append_customer_exposure_section(lines, report)
    lines.append("Current Risk Status")
    lines.append("-------------------")
    lines.append(str(summary.get("current_status")))
    lines.append("")
    lines.append("Recommended Immediate Actions")
    lines.append("-----------------------------")
    for action in actions.get("immediate", []):
        lines.append(f"- {action}")
    lines.append("")
    lines.append("Evidence Table")
    lines.append("--------------")
    if not findings:
        lines.append("No findings were generated.")
    for finding in findings:
        lines.append(f"- {finding.get('finding_id')} | {finding.get('severity')} | {finding.get('title')}")
        lines.append(f"  Claim: {finding.get('claim')}")
        lines.append(f"  Evidence IDs: {', '.join(finding.get('evidence_event_ids') or [])}")
    lines.append("")
    lines.append("Limitations")
    lines.append("-----------")
    for limitation in report.get("limitations", []):
        lines.append(f"- {limitation}")
    lines.append("")
    lines.append("Chain-of-Custody Appendix")
    lines.append("-------------------------")
    lines.append(f"See {report.get('chain_of_custody_ref')} for source bundle and output hashes.")
    lines.append("")
    return "\n".join(lines)


def render_html_report(report: dict[str, Any]) -> str:
    """Render static HTML with all untrusted values escaped."""

    summary = report.get("executive_summary", {})
    findings = report.get("findings", [])
    actions = report.get("recommended_actions", {})
    assessment = report.get("assessment", {})
    html: list[str] = []
    html.append("<!doctype html>")
    html.append("<html lang=\"en\"><head><meta charset=\"utf-8\">")
    html.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    html.append(f"<title>TracePack IR Report {escape(report.get('case_id'), 120)}</title>")
    html.append(
        "<style>"
        "body{font-family:Arial,sans-serif;margin:2rem;line-height:1.45;color:#202124;background:#fff}"
        "header{border-bottom:2px solid #202124;margin-bottom:1rem}"
        "h1,h2{letter-spacing:0} .warn{background:#fff3cd;border:1px solid #ffe08a;padding:.75rem}"
        "table{border-collapse:collapse;width:100%;margin:1rem 0} th,td{border:1px solid #ccc;padding:.45rem;text-align:left;vertical-align:top}"
        ".sev-critical,.sev-high{font-weight:bold;color:#8b0000}.sev-medium{font-weight:bold;color:#8a5a00}.sev-low,.sev-info{color:#444}"
        "code{white-space:pre-wrap;word-break:break-word}"
        "</style></head><body>"
    )
    html.append("<header><h1>TracePack IR Final Report</h1>")
    html.append(f"<p><strong>Case ID:</strong> {escape(report.get('case_id'))}<br>")
    html.append(f"<strong>Generated UTC:</strong> {escape(report.get('generated_at_utc'))}</p></header>")
    html.append("<p class=\"warn\">Authorized-use, report-only software. TracePack IR does not clean, delete, quarantine, or remediate systems.</p>")
    html.append("<h2>Executive Summary</h2>")
    html.append(f"<p>{escape(summary.get('plain_english_summary'))}</p>")
    html.append("<h2>Confirmed, Likely, and Unknown</h2>")
    for title, key in [
        ("Confirmed from supplied evidence", "confirmed"),
        ("Likely or requires human confirmation", "likely"),
        ("Unknown or not proven by this evidence", "unknown"),
    ]:
        html.append(f"<h3>{escape(title)}</h3>")
        entries = assessment.get(key, [])
        if not entries:
            html.append("<p>No entries in this category.</p>")
            continue
        html.append("<ul>")
        for entry in entries:
            html.append(f"<li>{escape(entry)}</li>")
        html.append("</ul>")
    html.append("<ul>")
    for key in ["overall_severity", "overall_confidence", "first_observed_activity_utc", "likely_initial_host", "likely_initial_user", "current_status"]:
        html.append(f"<li><strong>{escape(key.replace('_', ' ').title())}:</strong> {escape(summary.get(key))}</li>")
    html.append("</ul>")
    html.append("<h2>Systems Examined</h2><ul>")
    for host in report.get("scope", {}).get("hosts_examined", []):
        html.append(f"<li>{escape(host)}</li>")
    html.append("</ul>")
    html.append("<h2>Findings</h2>")
    html.append("<table><thead><tr><th>ID</th><th>Severity</th><th>Confidence</th><th>Title</th><th>Claim</th><th>Evidence IDs</th></tr></thead><tbody>")
    for finding in findings:
        sev = escape(finding.get("severity"))
        html.append(
            "<tr>"
            f"<td>{escape(finding.get('finding_id'))}</td>"
            f"<td class=\"sev-{sev}\">{sev}</td>"
            f"<td>{escape(finding.get('confidence'))}</td>"
            f"<td>{escape(finding.get('title'))}</td>"
            f"<td>{escape(finding.get('claim'))}</td>"
            f"<td><code>{escape(', '.join(finding.get('evidence_event_ids') or []), 2000)}</code></td>"
            "</tr>"
        )
    html.append("</tbody></table>")
    html.append("<h2>Recommended Immediate Actions</h2><ul>")
    for action in actions.get("immediate", []):
        html.append(f"<li>{escape(action)}</li>")
    html.append("</ul>")
    _append_customer_exposure_html(html, report)
    html.append("<h2>Attack Story</h2>")
    for phase, entries in report.get("attack_story", {}).items():
        html.append(f"<h3>{escape(str(phase).replace('_', ' ').title())}</h3>")
        if not entries:
            html.append("<p>No evidence-backed finding in this phase.</p>")
            continue
        html.append("<ul>")
        for entry in entries:
            html.append(f"<li>{escape(entry)}</li>")
        html.append("</ul>")
    html.append("<h2>Limitations</h2><ul>")
    for limitation in report.get("limitations", []):
        html.append(f"<li>{escape(limitation)}</li>")
    html.append("</ul>")
    html.append("<h2>Chain of Custody</h2>")
    html.append(f"<p>See {escape(report.get('chain_of_custody_ref'))} for source bundle and output hashes.</p>")
    html.append("</body></html>")
    return "\n".join(html) + "\n"


def build_chain_of_custody(report: dict[str, Any], bundles: list[EvidenceBundle], output_paths: dict[str, Path]) -> dict[str, Any]:
    """Build chain-of-custody metadata for source bundles and generated outputs."""

    generated = []
    for label, path in sorted(output_paths.items()):
        if label == "chain" or not path.exists():
            continue
        generated.append(
            {
                "label": label,
                "path": path.name,
                "size_bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    return {
        "schema_version": "1.0",
        "case_id": report.get("case_id"),
        "generated_at_utc": report.get("generated_at_utc"),
        "custody_note": "Generated from supplied evidence on an offline analysis workstation. Preserve original bundles separately.",
        "source_bundles": [
            {
                "host": bundle.hostname,
                "source_path": str(bundle.source_path),
                "manifest_collection_id": bundle.manifest.get("collection_id"),
                "collector_version": bundle.host_summary.get("collector_version"),
                "collection_started_utc": bundle.host_summary.get("collection_started_utc"),
                "collection_finished_utc": bundle.host_summary.get("collection_finished_utc"),
            }
            for bundle in bundles
        ],
        "generated_outputs": generated,
    }


def _append_story_section(lines: list[str], title: str, report: dict[str, Any], phase: str) -> None:
    lines.append(title)
    lines.append("-" * len(title))
    entries = report.get("attack_story", {}).get(phase, [])
    if entries:
        for entry in entries:
            lines.append(f"- {entry}")
    else:
        lines.append("No evidence-backed finding in this phase.")
    lines.append("")


def _append_assessment_list(lines: list[str], title: str, entries: list[str]) -> None:
    lines.append(title + ":")
    if entries:
        for entry in entries:
            lines.append(f"- {entry}")
    else:
        lines.append("- No entries in this category.")


def _append_customer_exposure_section(lines: list[str], report: dict[str, Any]) -> None:
    exposure = report.get("customer_exposure") or {}
    rows = list(exposure.get("rows") or [])
    summary = exposure.get("summary") or {}
    lines.append("Customer Exposure Matrix")
    lines.append("------------------------")
    if not rows:
        lines.append("No customer exposure rows were generated from supplied cloud exports.")
        lines.append("")
        return
    lines.append(
        f"{summary.get('external_recipient_count', 0)} external recipient(s), "
        f"{summary.get('message_row_count', len(rows))} outbound row(s), "
        f"{summary.get('payment_themed_row_count', 0)} payment-themed row(s)."
    )
    lines.append("See customer_exposure.csv for the full recipient list.")
    for row in rows[:10]:
        lines.append(
            "- "
            f"{row.get('message_timestamp_utc') or 'unknown time'} | "
            f"{row.get('compromised_account') or 'unknown sender'} -> "
            f"{row.get('external_recipient') or 'unknown recipient'} | "
            f"{row.get('risk_flags') or 'no flags'} | "
            f"{row.get('subject') or '<no subject>'}"
        )
    if len(rows) > 10:
        lines.append(f"- ... {len(rows) - 10} additional row(s) omitted from text report.")
    lines.append("")


def _append_customer_exposure_html(html: list[str], report: dict[str, Any]) -> None:
    exposure = report.get("customer_exposure") or {}
    rows = list(exposure.get("rows") or [])
    summary = exposure.get("summary") or {}
    html.append("<h2>Customer Exposure Matrix</h2>")
    if not rows:
        html.append("<p>No customer exposure rows were generated from supplied cloud exports.</p>")
        return
    html.append(
        "<p>"
        f"{escape(summary.get('external_recipient_count', 0))} external recipient(s), "
        f"{escape(summary.get('message_row_count', len(rows)))} outbound row(s), "
        f"{escape(summary.get('payment_themed_row_count', 0))} payment-themed row(s). "
        "See customer_exposure.csv for the full recipient list."
        "</p>"
    )
    html.append(
        "<table><thead><tr>"
        "<th>Time UTC</th><th>Account</th><th>External Recipient</th><th>Subject</th><th>Risk Flags</th><th>Evidence</th>"
        "</tr></thead><tbody>"
    )
    for row in rows[:100]:
        html.append(
            "<tr>"
            f"<td>{escape(row.get('message_timestamp_utc'))}</td>"
            f"<td>{escape(row.get('compromised_account'))}</td>"
            f"<td>{escape(row.get('external_recipient'))}</td>"
            f"<td>{escape(row.get('subject'))}</td>"
            f"<td>{escape(row.get('risk_flags'))}</td>"
            f"<td><code>{escape(row.get('evidence_ref'))}</code></td>"
            "</tr>"
        )
    html.append("</tbody></table>")
    if len(rows) > 100:
        html.append(f"<p>{escape(len(rows) - 100)} additional row(s) omitted from HTML table.</p>")


def _write_customer_exposure_csv(path: Path, rows: list[dict[str, str]]) -> None:
    fieldnames = [
        "message_timestamp_utc",
        "compromised_account",
        "external_recipient",
        "recipient_domain",
        "subject",
        "message_id",
        "delivery_status",
        "risk_flags",
        "confidence",
        "evidence_event_id",
        "evidence_ref",
        "source_platform",
        "notes",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
