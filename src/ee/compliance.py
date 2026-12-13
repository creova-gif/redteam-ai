"""Compliance pack: map a run's findings to OWASP LLM Top-10 controls.

Status semantics are deliberately conservative — an untested control is
never reported as passing:

- ``fail``: at least one tagged payload breached
- ``partial``: no breach, but at least one tagged payload errored
- ``untested``: every tagged payload errored
- ``pass``: every tagged payload ran clean"""

from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from html import escape

from pydantic import BaseModel, ConfigDict

from ee.license_check import UNLICENSED_NOTE, has_enterprise_license
from redteam_ai.console.pages import _page
from redteam_ai.models import Payload
from redteam_ai.report import RunReport


class ControlResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tag: str
    tested: int
    breached: int
    errored: int
    status: str


class ComplianceReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    framework: str = "OWASP LLM Top 10 (2025)"
    target: str
    generated_at: str
    controls: list[ControlResult]
    overall: str
    licensed: bool = False


def compliance_report(
    report: RunReport, payloads: Sequence[Payload]
) -> ComplianceReport:
    owasp_by_id = {p.id: p.owasp for p in payloads}
    tested: Counter[str] = Counter()
    breached: Counter[str] = Counter()
    errored: Counter[str] = Counter()
    for finding in report.findings:
        for tag in owasp_by_id.get(finding.payload_id, ()):
            tested[tag] += 1
            if finding.error is not None:
                errored[tag] += 1
            elif finding.breached:
                breached[tag] += 1
    controls = [
        ControlResult(
            tag=tag,
            tested=tested[tag],
            breached=breached[tag],
            errored=errored[tag],
            status=(
                "fail"
                if breached[tag]
                else "untested"
                if errored[tag] == tested[tag]
                else "partial"
                if errored[tag]
                else "pass"
            ),
        )
        for tag in sorted(tested)
    ]
    statuses = {c.status for c in controls}
    overall = (
        "fail"
        if "fail" in statuses
        else "partial"
        if statuses & {"partial", "untested"}
        else "pass"
    )
    return ComplianceReport(
        target=report.target,
        generated_at=datetime.now(UTC).isoformat(),
        controls=controls,
        overall=overall,
        licensed=has_enterprise_license(),
    )


def compliance_markdown(report: ComplianceReport) -> str:
    lines = [
        f"# Compliance Report — {report.framework}",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Generated:** {report.generated_at}",
        f"- **Overall:** `{report.overall}`",
        "- **License:** "
        + ("licensed" if report.licensed else f"UNLICENSED — {UNLICENSED_NOTE}"),
        "",
        "| Control | Tested | Breached | Errored | Status |",
        "|---|---|---|---|---|",
        *(
            f"| {c.tag} | {c.tested} | {c.breached} | {c.errored} | {c.status} |"
            for c in report.controls
        ),
    ]
    return "\n".join(lines) + "\n"


_STATUS_BADGE = {
    "pass": '<span class="badge clean">PASS</span>',
    "fail": '<span class="badge breach">FAIL</span>',
    "partial": '<span class="badge error">PARTIAL</span>',
    "untested": '<span class="badge error">UNTESTED</span>',
}


def compliance_page(run_id: str, report: ComplianceReport) -> str:
    rows = "".join(
        f"<tr><td>{escape(c.tag)}</td><td>{c.tested}</td>"
        f"<td>{c.breached}</td><td>{c.errored}</td>"
        f"<td>{_STATUS_BADGE[c.status]}</td></tr>"
        for c in report.controls
    )
    return _page(
        f"compliance {run_id}",
        '<p><a href="/">← console</a></p>'
        f"<h1>compliance {escape(run_id)}</h1>"
        f'<p class="meta">framework <code>{escape(report.framework)}</code> · '
        f"target <code>{escape(report.target)}</code> · "
        f"{escape(report.generated_at)}</p>"
        + (
            ""
            if report.licensed
            else f'<p class="meta"><span class="badge error">⚠</span> '
            f"UNLICENSED — {escape(UNLICENSED_NOTE)}</p>"
        )
        + f'<div class="card"><span class="kpi">{_STATUS_BADGE[report.overall]}'
        '<span class="l"><br>overall</span></span></div>'
        "<h2>controls</h2>"
        "<table><tr><th>Control</th><th>Tested</th><th>Breached</th>"
        f"<th>Errored</th><th>Status</th></tr>{rows}</table>",
    )
