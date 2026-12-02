"""TracePack IR command-line interface."""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from . import TOOL_NAME, __version__
from .cloud_imports import build_customer_exposure, detect_cloud_findings, normalize_cloud_exports
from .correlation import build_report_data
from .demo_data import CASE_ID as DEMO_CASE_ID, generate_demo_evidence
from .detectors import detect_findings
from .evidence_loader import load_evidence, validate_input
from .normalizer import normalize_bundles
from .report_writer import write_outputs


SAFETY_BANNER = (
    "TracePack IR is authorized-use, report-only software. "
    "It does not remediate systems, execute malware, scan networks, or upload evidence."
)
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def main(argv: list[str] | None = None) -> int:
    """Run the CLI."""

    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level parser."""

    parser = argparse.ArgumentParser(
        prog="python -m tracepack",
        description=f"{TOOL_NAME} offline analyzer. {SAFETY_BANNER}",
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    sub = parser.add_subparsers(dest="command")

    demo = sub.add_parser("demo", help="Generate synthetic evidence and run analysis.")
    demo.add_argument("--output", required=True, type=Path, help="Output folder for demo evidence and reports.")
    demo.set_defaults(func=cmd_demo)

    analyze = sub.add_parser("analyze", help="Analyze an evidence folder and write reports.")
    analyze.add_argument("--input", required=True, type=Path, help="Evidence bundle or folder containing host bundles.")
    analyze.add_argument("--output", required=True, type=Path, help="Report output folder.")
    analyze.add_argument("--case-id", required=True, help="Case ID to place in reports.")
    analyze.add_argument(
        "--allow-invalid",
        action="store_true",
        help="Continue analysis even when evidence validation reports errors.",
    )
    analyze.set_defaults(func=cmd_analyze)

    validate = sub.add_parser("validate", help="Validate evidence bundle manifests and hashes.")
    validate.add_argument("--input", required=True, type=Path, help="Evidence bundle or folder containing host bundles.")
    validate.set_defaults(func=cmd_validate)
    return parser


def cmd_demo(args: argparse.Namespace) -> int:
    """Generate demo evidence and run analysis."""

    output: Path = args.output
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, exist_ok=True)
    evidence_dir = output / "evidence"
    generate_demo_evidence(evidence_dir, reset=True)
    paths = analyze(evidence_dir, output, DEMO_CASE_ID)
    print(SAFETY_BANNER)
    print(f"Demo evidence: {evidence_dir}")
    print(f"Reports: {output}")
    for label, path in sorted(paths.items()):
        print(f"{label}: {path}")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    """Run analysis on evidence."""

    ok, errors, warnings = validate_input(args.input)
    for warning in warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    if not ok and not args.allow_invalid:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print("Evidence validation failed. Re-run with --allow-invalid to generate a gap-aware report anyway.", file=sys.stderr)
        return 1
    if errors:
        for error in errors:
            print(f"WARNING: validation error allowed: {error}", file=sys.stderr)
    paths = analyze(args.input, args.output, args.case_id)
    print(SAFETY_BANNER)
    print(f"Analyzed evidence from {args.input}")
    for label, path in sorted(paths.items()):
        print(f"{label}: {path}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    """Validate evidence."""

    ok, errors, warnings = validate_input(args.input)
    for warning in warnings:
        print(f"WARNING: {warning}")
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if ok:
        print(f"Validation passed for {args.input}")
        return 0
    return 1


def analyze(input_path: Path, output_path: Path, case_id: str) -> dict[str, Path]:
    """Analyze evidence and write all outputs."""

    bundles = load_evidence(input_path, case_id_override=case_id)
    timeline = normalize_bundles(bundles)
    cloud_events = normalize_cloud_exports(input_path)
    timeline.extend(cloud_events)
    timeline.sort(key=lambda event: (event.timestamp_utc or "", event.host, event.raw_ref))
    if not bundles and not cloud_events:
        raise SystemExit(f"No evidence bundles or cloud exports found under {input_path}")
    customer_exposure = build_customer_exposure(cloud_events)
    rules_dir = Path(__file__).resolve().parents[1] / "rules"
    findings = detect_findings(timeline, bundles, rules_dir)
    findings.extend(detect_cloud_findings(cloud_events, customer_exposure))
    findings.sort(key=lambda item: (-SEVERITY_RANK.get(item.severity, 0), item.first_seen_utc or "", item.title))
    report = build_report_data(case_id, bundles, timeline, findings, customer_exposure=customer_exposure)
    return write_outputs(output_path, report, timeline, findings, bundles)
