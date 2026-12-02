"""Lightweight schema constants used by docs and tests."""

EVIDENCE_MANIFEST_REQUIRED = [
    "schema_version",
    "tool_name",
    "case_id",
    "collection_id",
    "hostname",
    "collection_started_utc",
    "collection_finished_utc",
    "files",
]

NORMALIZED_EVENT_REQUIRED = [
    "event_uid",
    "timestamp_utc",
    "host",
    "source",
    "event_id",
    "category",
    "raw_ref",
]

FINDING_REQUIRED = [
    "finding_id",
    "title",
    "severity",
    "confidence",
    "category",
    "claim",
    "evidence_event_ids",
]
