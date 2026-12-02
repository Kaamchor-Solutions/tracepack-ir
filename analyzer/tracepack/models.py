"""Core data models for the TracePack IR analyzer."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class EvidenceBundle:
    """A host evidence bundle loaded from disk."""

    case_id: str
    host_id: str
    hostname: str
    source_path: Path
    manifest: dict[str, Any]
    host_summary: dict[str, Any]
    artefacts: dict[str, Any] = field(default_factory=dict)
    validation_errors: list[str] = field(default_factory=list)
    validation_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["source_path"] = str(self.source_path)
        return data


@dataclass
class NormalizedEvent:
    """A normalized timeline event derived from raw evidence."""

    event_uid: str
    timestamp_utc: str | None
    host: str
    source: str
    event_id: int | str | None
    category: str
    actor: str | None = None
    process: str | None = None
    parent_process: str | None = None
    command_line_redacted: str | None = None
    path: str | None = None
    remote_ip: str | None = None
    remote_port: int | str | None = None
    domain: str | None = None
    file_hash: str | None = None
    registry_key: str | None = None
    summary: str = ""
    mitre_candidates: list[str] = field(default_factory=list)
    raw_ref: str = ""
    raw: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A detector finding with evidence references."""

    finding_id: str
    title: str
    severity: str
    confidence: str
    category: str
    mitre_attack: list[str]
    host: str | None
    affected_account: str | None
    first_seen_utc: str | None
    last_seen_utc: str | None
    claim: str
    evidence_event_ids: list[str]
    evidence_summary: list[str]
    recommended_action: str
    limitations: list[str] = field(default_factory=list)
    source_rule: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AnalysisResult:
    """Complete analyzer result before report serialization."""

    case_id: str
    bundles: list[EvidenceBundle]
    timeline: list[NormalizedEvent]
    findings: list[Finding]
    attack_story: dict[str, list[str]]
    report: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "bundles": [bundle.to_dict() for bundle in self.bundles],
            "timeline": [event.to_dict() for event in self.timeline],
            "findings": [finding.to_dict() for finding in self.findings],
            "attack_story": self.attack_story,
            "report": self.report,
        }
