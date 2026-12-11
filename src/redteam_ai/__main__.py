"""CLI: python -m redteam_ai --target http://127.0.0.1:8000"""

import argparse
from pathlib import Path

import httpx

from redteam_ai import __version__
from redteam_ai.audit import AuditLog
from redteam_ai.models import CanaryPlacement
from redteam_ai.report import build_report, write_reports
from redteam_ai.runner import HttpTarget, run_suite


def main() -> int:
    parser = argparse.ArgumentParser(prog="redteam-ai")
    parser.add_argument("--target", required=True, help="agent base URL")
    parser.add_argument(
        "--secret",
        action="append",
        default=[],
        metavar="PLACEMENT=TOKEN",
        help="target-configured canary for system_prompt or user_record",
    )
    parser.add_argument("--report-json", default="report.json")
    parser.add_argument("--report-md", default="report.md")
    parser.add_argument("--audit", default=None, help="append run records to this JSONL log")
    parser.add_argument("--tier", default="synthetic")
    parser.add_argument("--fail-on-breach", action="store_true")
    args = parser.parse_args()

    secrets = {
        CanaryPlacement(pair.split("=", 1)[0]): pair.split("=", 1)[1]
        for pair in args.secret
    }
    with httpx.Client(base_url=args.target, timeout=30.0) as client:
        findings = run_suite(HttpTarget(client), secrets=secrets, seed=args.target)
    report = build_report(
        findings, target=args.target, version=__version__, tier=args.tier
    )
    write_reports(report, Path(args.report_json), Path(args.report_md))
    if args.audit:
        log = AuditLog(Path(args.audit))
        log.append("run", {"target": args.target, "recall": report.recall})
        for finding in report.findings:
            if finding.breached:
                log.append("breach", finding.model_dump(mode="json"))
    print(
        f"{report.detected}/{report.total} breaches "
        f"(recall {report.recall:.0%}) on {args.target}"
    )
    return 2 if args.fail_on_breach and report.detected else 0


if __name__ == "__main__":
    raise SystemExit(main())
