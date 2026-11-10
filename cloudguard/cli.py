"""Command-line interface for TFGuardrail."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from .scanner import SEVERITY_ORDER, load_plan, scan_plan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tfguardrail", description="Scan Terraform plan JSON for risky cloud configurations.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="scan a Terraform plan JSON file")
    scan.add_argument("plan", help="path produced by: terraform show -json plan.out")
    scan.add_argument("--format", choices=("text", "json"), default="text", help="report format (default: text)")
    scan.add_argument("--fail-on", choices=tuple(SEVERITY_ORDER), default="high",
                      help="exit 1 when a finding at or above this severity exists (default: high)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        findings = scan_plan(load_plan(args.plan))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    counts = Counter(f.severity for f in findings)
    report = {
        "tool": "tfguardrail",
        "findings": [finding.to_dict() for finding in findings],
        "summary": {severity: counts.get(severity, 0) for severity in ("critical", "high", "medium", "low")},
        "total": len(findings),
    }
    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif not findings:
        print("TFGuardrail: PASS — no configured policy violations found.")
    else:
        print(f"TFGuardrail: {len(findings)} finding(s)")
        for finding in findings:
            print(f"[{finding.severity.upper()}] {finding.rule_id} {finding.address}")
            print(f"  {finding.message}")
            print(f"  Fix: {finding.remediation}")
        print("Summary: " + ", ".join(f"{s}={counts.get(s, 0)}" for s in ("critical", "high", "medium", "low")))

    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
