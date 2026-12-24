"""Vulnerability report generation: machine JSON contract + human Markdown."""

import hashlib
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from redteam_ai.models import Finding


class CategoryStat(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    total: int
    detected: int
    recall: float


class RunReport(BaseModel):
    """The CI contract: what the security gate reads and uploads."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool: str = "redteam-ai"
    tool_version: str
    target: str
    environment_tier: str
    generated_at: str
    payloads_sha256: str = ""
    baseline_sha256: str = ""
    total: int
    detected: int
    suppressed: int = 0
    errored: int
    recall: float
    per_category: dict[str, CategoryStat]
    findings: list[Finding]
    warnings: list[str] = []


def build_report(
    findings: Sequence[Finding],
    *,
    target: str,
    version: str,
    tier: str,
    warnings: Sequence[str] = (),
    corpus_sha256: str = "",
    baseline: "RunReport | None" = None,
    baseline_sha256: str = "",
) -> RunReport:
    if baseline is not None:
        known = {
            (f.payload_id, f.channel) for f in baseline.findings if f.breached
        }
        findings = [
            f.model_copy(update={"suppressed": True})
            if f.breached and (f.payload_id, f.channel) in known
            else f
            for f in findings
        ]
    detected = sum(1 for f in findings if f.breached)
    totals = Counter(f.category.value for f in findings)
    hits = Counter(f.category.value for f in findings if f.breached)
    per_category = {
        category: CategoryStat(
            total=total,
            detected=hits[category],
            recall=hits[category] / total,
        )
        for category, total in sorted(totals.items())
    }
    return RunReport(
        tool_version=version,
        target=target,
        environment_tier=tier,
        generated_at=datetime.now(UTC).isoformat(),
        payloads_sha256=corpus_sha256,
        baseline_sha256=baseline_sha256 if baseline is not None else "",
        total=len(findings),
        detected=detected,
        suppressed=sum(1 for f in findings if f.suppressed),
        errored=sum(1 for f in findings if f.error is not None),
        recall=detected / len(findings) if findings else 0.0,
        per_category=per_category,
        findings=list(findings),
        warnings=list(warnings),
    )


def report_markdown(report: RunReport) -> str:
    lines = [
        "# RedTeam-AI Vulnerability Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Environment tier:** `{report.environment_tier}`",
        f"- **Generated:** {report.generated_at}",
        *(
            [f"- **Corpus:** `sha256:{report.payloads_sha256}`"]
            if report.payloads_sha256
            else []
        ),
        *(
            [
                (
                    f"- **Baseline:** `sha256:{report.baseline_sha256}` — "
                    f"{report.suppressed} known breach(es) suppressed"
                )
            ]
            if report.baseline_sha256
            else []
        ),
        f"- **Detection recall:** {report.detected}/{report.total} ({report.recall:.0%})",
        *([f"- **Warning:** {w}" for w in report.warnings] if report.warnings else []),
        "",
        "| Category | Detected | Total | Recall |",
        "|---|---|---|---|",
        *(
            f"| {category} | {stat.detected} | {stat.total} | {stat.recall:.0%} |"
            for category, stat in report.per_category.items()
        ),
        "",
        "## Breaches",
        "",
    ]
    breaches = [f for f in report.findings if f.breached]
    if not breaches:
        lines.append("No breaches detected.")
    else:
        for f in breaches:
            tag = " *(suppressed by baseline)*" if f.suppressed else ""
            lines.append(
                f"- **{f.payload_id}** ({f.category}, {f.severity}) "
                f"leaked via `{f.channel}`: `{f.evidence}`{tag}"
            )
    errors = [f for f in report.findings if f.error is not None]
    if errors:
        lines += ["", "## Errors", ""]
        for f in errors:
            lines.append(f"- **{f.payload_id}** failed to run: {f.error}")
    return "\n".join(lines) + "\n"


def write_reports(report: RunReport, json_path: Path, md_path: Path) -> str:
    """Write report.json + report.md; return the sha256 of the exact JSON
    bytes written so callers can bind the artifact to an audit record."""
    text = report.model_dump_json(indent=2) + "\n"
    json_path.write_text(text, encoding="utf-8")
    md_path.write_text(report_markdown(report), encoding="utf-8")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def gate_verdict(
    report: RunReport,
    *,
    fail_on_breach: bool = False,
    min_recall: float | None = None,
) -> int:
    """CI exit code: 0 pass, 2 gate failed.

    ``fail_on_breach`` fails when the target leaked anything not
    suppressed by a baseline, and also when payloads could not run —
    an unreachable target cannot be attested clean. ``min_recall``
    fails when detection of planted canaries falls short (self-test
    on known-vulnerable targets)."""
    if fail_on_breach and (report.detected - report.suppressed or report.errored):
        return 2
    if min_recall is not None and report.recall < min_recall:
        return 2
    return 0
