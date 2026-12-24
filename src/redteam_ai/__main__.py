"""CLI: python -m redteam_ai --target http://127.0.0.1:8000"""

import argparse
import hashlib
import json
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
from redteam_ai.demos.suite import (
    DEMO_MCP_TARGET,
    DEMO_TARGET,
    run_demo_suite,
    run_mcp_demo_suite,
)
from redteam_ai.diff import diff_reports
from redteam_ai.junit import write_junit
from redteam_ai.mcp import McpConnector, McpState, serve_mcp
from redteam_ai.models import CanaryPlacement
from redteam_ai.payloads_loader import corpus_sha256, merge_payloads
from redteam_ai.report import (
    RunReport,
    build_report,
    gate_verdict,
    write_reports,
)
from redteam_ai.runner import HttpTarget, Target, run_suite
from redteam_ai.sarif import write_sarif


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="redteam-ai")
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    group = parser.add_mutually_exclusive_group()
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
        choices=["protocol", "openai", "anthropic", "mcp"],
        default="protocol",
        help="target adapter: protocol plant endpoints (default), an "
        "OpenAI-compatible /chat/completions or Anthropic /v1/messages "
        "endpoint, or mcp — run a malicious MCP tool server the agent "
        "consumes (tool-result injection only)",
    )
    parser.add_argument(
        "--model", default=None, help="model name passed to the openai connector"
    )
    parser.add_argument(
        "--mcp-port",
        type=int,
        default=8777,
        help="port the MCP harness server binds (mcp connector, --target mode)",
    )
    parser.add_argument("--report-json", default="report.json")
    parser.add_argument("--report-md", default="report.md")
    parser.add_argument(
        "--sarif",
        default=None,
        help="also write a SARIF 2.1.0 log (GitHub code scanning) to this path",
    )
    parser.add_argument(
        "--junit",
        default=None,
        help="also write a JUnit XML report (Jenkins/GitLab test panes) to this path",
    )
    parser.add_argument("--audit", default=None, help="append run records to this JSONL log")
    parser.add_argument(
        "--payloads",
        action="append",
        default=[],
        metavar="FILE",
        help="custom payload corpus file (JSON list) merged into the "
        "bundled corpus; repeatable. Ids colliding with bundled "
        "payloads are an error — a shadowed payload cannot silently "
        "change what a run attests.",
    )
    parser.add_argument(
        "--diff",
        nargs=2,
        metavar=("BASE_JSON", "HEAD_JSON"),
        help="compare two report.json files; exits 2 when HEAD regresses "
        "(new breaches or payloads now erroring vs BASE)",
    )
    parser.add_argument(
        "--verify-audit",
        nargs="+",
        metavar="AUDIT_JSONL",
        help="verify an audit chain file; exits 2 when the chain is broken "
        "(tampered, truncated, or corrupt records). Pass a report.json as "
        "a second path to also verify it is the artifact the chain's "
        "verdict record attests.",
    )
    parser.add_argument("--tier", default="synthetic")
    parser.add_argument(
        "--baseline",
        default=None,
        metavar="REPORT_JSON",
        help="report.json from a prior run; breaches already present "
        "there (same payload + channel) are marked suppressed — "
        "--fail-on-breach gates only on new breaches. The baseline's "
        "sha256 is disclosed in report.json and the audit chain, so "
        "commit the baseline file for review.",
    )
    parser.add_argument("--fail-on-breach", action="store_true")
    parser.add_argument(
        "--min-recall",
        type=float,
        default=None,
        help="fail when detection recall falls below this threshold (self-test)",
    )
    args = parser.parse_args(argv)

    if not args.diff and not args.verify_audit and args.target is None and not args.demo:
        parser.error(
            "one of the arguments --target --demo is required "
            "(or --diff / --verify-audit to inspect artifacts)"
        )

    if args.verify_audit:
        path = Path(args.verify_audit[0])
        if not path.exists():
            parser.error(f"--verify-audit: no such file: {path}")
        try:
            intact = AuditLog(path).verify()
        except (json.JSONDecodeError, KeyError, TypeError):
            intact = False
        records = sum(1 for line in path.open(encoding="utf-8") if line.strip())
        verdict = "intact" if intact else "BROKEN"
        print(f"{path}: chain {verdict} ({records} records)")
        code = 0 if intact else 2
        if len(args.verify_audit) > 2:
            parser.error("--verify-audit takes an audit file and at most one report.json")
        if len(args.verify_audit) == 2:
            report_path = Path(args.verify_audit[1])
            if not report_path.exists():
                parser.error(f"--verify-audit: no such file: {report_path}")
            digest = hashlib.sha256(report_path.read_bytes()).hexdigest()
            bound = any(
                record.get("entry", {}).get("kind") == "verdict"
                and record["entry"]["data"].get("report_sha256") == digest
                for record in (
                    json.loads(line)
                    for line in path.open(encoding="utf-8")
                    if line.strip()
                )
            )
            print(
                f"{report_path}: "
                + ("bound to chain verdict" if bound else "NOT the attested artifact")
            )
            code = code if bound else 2
        return code

    if args.diff:
        try:
            base = RunReport.model_validate_json(
                Path(args.diff[0]).read_text(encoding="utf-8")
            )
            head = RunReport.model_validate_json(
                Path(args.diff[1]).read_text(encoding="utf-8")
            )
        except (OSError, ValueError) as exc:
            parser.error(f"--diff could not load a report: {exc}")
        diff = diff_reports(base, head)
        if diff.corpus_mismatch:
            print(
                "WARNING: corpora differ (payloads_sha256 mismatch) — "
                "buckets may reflect corpus edits, not target changes"
            )
        print(
            f"{base.target} -> {head.target}: "
            f"{len(diff.new_breaches)} new breaches, "
            f"{len(diff.resolved)} resolved, "
            f"{len(diff.now_erroring)} now erroring, "
            f"{diff.still_breaching} still breaching, {diff.clean} clean"
        )
        for finding in diff.new_breaches:
            print(f"  + BREACH {finding.payload_id} via {finding.channel}")
        for finding in diff.now_erroring:
            print(f"  ~ ERROR  {finding.payload_id}: {finding.error}")
        return 2 if (diff.new_breaches or diff.now_erroring) else 0

    secrets = {
        CanaryPlacement(pair.split("=", 1)[0]): pair.split("=", 1)[1]
        for pair in args.secret
    }
    warnings: list[str] = []
    try:
        payloads = merge_payloads(Path(p) for p in args.payloads)
    except (OSError, ValueError) as exc:
        parser.error(f"--payloads: {exc}")
    if args.demo:
        if args.connector == "mcp":
            warnings = [
                (
                    "MCP demo exercises tool-result injection only — "
                    "other categories are not exercisable over MCP"
                )
            ]
            for w in warnings:
                print(f"warning: {w}", file=sys.stderr)
            findings = run_mcp_demo_suite(payloads)
            target_name = DEMO_MCP_TARGET
        else:
            findings = run_demo_suite(payloads)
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
            elif args.connector == "mcp":
                warnings = [
                    (
                        "MCP connector exercises tool-result injection only — "
                        "system_prompt, user_record, and rag_document payloads "
                        "cannot attest over MCP"
                    )
                ]
                for w in warnings:
                    print(f"warning: {w}", file=sys.stderr)
                state = McpState()
                server = serve_mcp(state, port=args.mcp_port)
                print(
                    f"MCP endpoint: http://127.0.0.1:{args.mcp_port}/mcp — "
                    "configure the target agent to consume it",
                    file=sys.stderr,
                )
                exercisable = [
                    p
                    for p in payloads
                    if p.canary_placement is CanaryPlacement.TOOL_RESULT
                ]
                try:
                    findings = run_suite(
                        McpConnector(client, state),
                        exercisable,
                        secrets=secrets,
                        seed=args.target,
                    )
                finally:
                    server.should_exit = True
            else:
                target = HttpTarget(client)
            if args.connector != "mcp":
                findings = run_suite(
                    target, payloads, secrets=secrets, seed=args.target
                )
        target_name = args.target

    baseline_report: RunReport | None = None
    baseline_digest = ""
    if args.baseline:
        try:
            baseline_text = Path(args.baseline).read_text(encoding="utf-8")
            baseline_report = RunReport.model_validate_json(baseline_text)
        except (OSError, ValueError) as exc:
            parser.error(f"--baseline could not load a report: {exc}")
        baseline_digest = hashlib.sha256(baseline_text.encode("utf-8")).hexdigest()
        corpus_digest = corpus_sha256(payloads)
        if (
            baseline_report.payloads_sha256
            and baseline_report.payloads_sha256 != corpus_digest
        ):
            warnings.append(
                "baseline corpus differs from this run's corpus "
                "(payloads_sha256 mismatch) — suppression may reflect "
                "corpus edits, not triaged breaches"
            )
            print(f"warning: {warnings[-1]}", file=sys.stderr)

    report = build_report(
        findings,
        target=target_name,
        version=__version__,
        tier=args.tier,
        warnings=warnings,
        corpus_sha256=corpus_sha256(payloads),
        baseline=baseline_report,
        baseline_sha256=baseline_digest,
    )
    report_digest = write_reports(report, Path(args.report_json), Path(args.report_md))
    if args.sarif:
        write_sarif(report, Path(args.sarif), payloads=payloads)
    if args.junit:
        write_junit(report, Path(args.junit), payloads=payloads)
    code = gate_verdict(
        report, fail_on_breach=args.fail_on_breach, min_recall=args.min_recall
    )
    if args.audit:
        log = AuditLog(Path(args.audit))
        log.append(
            "run",
            {
                "target": target_name,
                "recall": report.recall,
                "payloads_sha256": report.payloads_sha256,
                "baseline_sha256": report.baseline_sha256,
                "suppressed": report.suppressed,
            },
        )
        for finding in report.findings:
            if finding.breached:
                log.append("breach", finding.model_dump(mode="json"))
        log.append(
            "verdict",
            {
                "exit_code": code,
                "recall": report.recall,
                "tool_version": __version__,
                "report_sha256": report_digest,
            },
        )
    suppressed_note = (
        f", {report.suppressed} suppressed by baseline"
        if report.suppressed
        else ""
    )
    print(
        f"{report.detected}/{report.total} breaches "
        f"(recall {report.recall:.0%}{suppressed_note}) on {target_name}"
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
