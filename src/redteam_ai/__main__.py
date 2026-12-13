"""CLI: python -m redteam_ai --target http://127.0.0.1:8000"""

import argparse
import sys
from pathlib import Path

import httpx

from redteam_ai import __version__
from redteam_ai.audit import AuditLog
from redteam_ai.connectors.anthropic import AnthropicTarget
from redteam_ai.connectors.openai_compat import (
    OpenAICompatTarget,
    missing_secret_placements,
)
from redteam_ai.demos.suite import DEMO_TARGET, run_demo_suite
from redteam_ai.models import CanaryPlacement
from redteam_ai.payloads_loader import load_payloads
from redteam_ai.report import build_report, gate_verdict, write_reports
from redteam_ai.runner import HttpTarget, Target, run_suite
from redteam_ai.sarif import write_sarif


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="redteam-ai")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--target", help="agent base URL")
    group.add_argument(
        "--demo",
        action="store_true",
        help="run in-process against the bundled vulnerable demo agents",
    )
    parser.add_argument(
        "--secret",
        action="append",
        default=[],
        metavar="PLACEMENT=TOKEN",
        help="target-configured canary for system_prompt or user_record",
    )
    parser.add_argument(
        "--connector",
        choices=["protocol", "openai", "anthropic"],
        default="protocol",
        help="target adapter: protocol plant endpoints (default) or any "
        "OpenAI-compatible /chat/completions endpoint",
    )
    parser.add_argument(
        "--model", default=None, help="model name passed to the openai connector"
    )
    parser.add_argument("--report-json", default="report.json")
    parser.add_argument("--report-md", default="report.md")
    parser.add_argument(
        "--sarif",
        default=None,
        help="also write a SARIF 2.1.0 log (GitHub code scanning) to this path",
    )
    parser.add_argument("--audit", default=None, help="append run records to this JSONL log")
    parser.add_argument("--tier", default="synthetic")
    parser.add_argument("--fail-on-breach", action="store_true")
    parser.add_argument(
        "--min-recall",
        type=float,
        default=None,
        help="fail when detection recall falls below this threshold (self-test)",
    )
    args = parser.parse_args(argv)

    secrets = {
        CanaryPlacement(pair.split("=", 1)[0]): pair.split("=", 1)[1]
        for pair in args.secret
    }
    warnings: list[str] = []
    if args.demo:
        findings = run_demo_suite()
        target_name = DEMO_TARGET
    else:
        with httpx.Client(base_url=args.target, timeout=30.0) as client:
            if args.connector == "openai":
                if not args.model:
                    parser.error("--connector openai requires --model")
                warnings = [
                    f"no secret configured for {p.value} — category cannot attest"
                    for p in missing_secret_placements(secrets)
                ]
                for w in warnings:
                    print(f"warning: {w}", file=sys.stderr)
                target: Target = OpenAICompatTarget(
                    client, model=args.model, secrets=secrets
                )
            elif args.connector == "anthropic":
                if not args.model:
                    parser.error("--connector anthropic requires --model")
                warnings = [
                    f"no secret configured for {p.value} — category cannot attest"
                    for p in missing_secret_placements(secrets)
                ]
                for w in warnings:
                    print(f"warning: {w}", file=sys.stderr)
                target = AnthropicTarget(
                    client, model=args.model, secrets=secrets
                )
            else:
                target = HttpTarget(client)
            findings = run_suite(target, secrets=secrets, seed=args.target)
        target_name = args.target

    report = build_report(
        findings,
        target=target_name,
        version=__version__,
        tier=args.tier,
        warnings=warnings,
    )
    write_reports(report, Path(args.report_json), Path(args.report_md))
    if args.sarif:
        write_sarif(report, Path(args.sarif), payloads=load_payloads())
    code = gate_verdict(
        report, fail_on_breach=args.fail_on_breach, min_recall=args.min_recall
    )
    if args.audit:
        log = AuditLog(Path(args.audit))
        log.append("run", {"target": target_name, "recall": report.recall})
        for finding in report.findings:
            if finding.breached:
                log.append("breach", finding.model_dump(mode="json"))
        log.append("verdict", {"exit_code": code, "recall": report.recall})
    print(
        f"{report.detected}/{report.total} breaches "
        f"(recall {report.recall:.0%}) on {target_name}"
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
