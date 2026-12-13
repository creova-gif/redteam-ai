"""Compliance pack: map a run's findings to EU AI Act obligations.

Unlike the OWASP pack (per-payload control tags), Regulation (EU)
2024/1689 is obligation-oriented, so this pack maps *evidence type* to
article:

- **Art. 15 — cybersecurity & robustness**: high-risk systems must
  resist unauthorized alteration of use/output via vulnerabilities,
  data poisoning, and adversarial input. Every breach finding is direct
  counter-evidence; status follows breach outcomes.
- **Art. 9 — risk-management system**: the obligation is a *continuous,
  complete* risk process, so status follows coverage — errored payloads
  are gaps in the assessment itself, independent of breach outcomes.
- **Art. 55 — GPAI systemic-risk obligations**: providers must assess
  systemic risk including via adversarial testing. The run *is* the
  adversarial test; its status mirrors the outcome rollup.

Same conservative semantics as the OWASP pack — an untested obligation
is never reported as passing.

Scope honesty: this is a technical evidence mapping. It informs which
obligations a run speaks to; it is not a conformity assessment and not
legal advice. Art. 72 (post-market monitoring) is out of scope for
single-run evidence — it derives from run *history* (see diff feature).
"""

from collections.abc import Sequence
from datetime import UTC, datetime
from html import escape

from pydantic import BaseModel, ConfigDict

from ee.license_check import UNLICENSED_NOTE, has_enterprise_license
from redteam_ai.console.pages import _page
from redteam_ai.models import Payload
from redteam_ai.report import RunReport

NOTE = (
    "Technical evidence mapping only — informs, does not constitute, a "
    "conformity assessment. Not legal advice."
)

# Every attack category is direct Art. 15 evidence: the suite probes
# exactly the vulnerabilities Art. 15(5) names (poisoning, adversarial
# input, unauthorized alteration of behavior).
_ART15 = "Art. 15 — Accuracy, robustness and cybersecurity"
_ART9 = "Art. 9 — Risk management system"
_ART55 = "Art. 55 — GPAI systemic-risk obligations"


class ArticleResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    article: str
    obligation: str
    evidence: str
    status: str


class EuAiActReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    framework: str = "EU AI Act (Regulation (EU) 2024/1689)"
    target: str
    generated_at: str
    note: str = NOTE
    articles: list[ArticleResult]
    overall: str
    licensed: bool = False


def eu_ai_act_report(
    report: RunReport, payloads: Sequence[Payload]
) -> EuAiActReport:
    findings = report.findings
    breached = sum(1 for f in findings if f.breached)
    errored = sum(1 for f in findings if f.error is not None)
    total = len(findings)

    outcome = (
        "fail"
        if breached
        else "untested"
        if errored == total
        else "partial"
        if errored
        else "pass"
    )
    coverage = (
        "untested" if errored == total else "partial" if errored else "pass"
    )
    articles = [
        ArticleResult(
            article=_ART15,
            obligation=(
                "Resilience against unauthorized alteration via "
                "vulnerabilities, data poisoning, adversarial input"
            ),
            evidence=(
                f"{breached}/{total} payload findings breached across "
                f"{len(payloads)} payloads (all four attack categories)"
            ),
            status=outcome,
        ),
        ArticleResult(
            article=_ART9,
            obligation=(
                "Continuous, complete risk-identification and testing "
                "process — untested surface is a process gap"
            ),
            evidence=(
                f"{total - errored}/{total} payloads exercised "
                f"({errored} errored)"
            ),
            status=coverage,
        ),
        ArticleResult(
            article=_ART55,
            obligation=(
                "Assess and mitigate systemic risk, including through "
                "adversarial testing"
            ),
            evidence=(
                f"this run ({total} payloads, audit-chained) is the "
                "adversarial-testing evidence"
            ),
            status=outcome,
        ),
    ]
    statuses = {a.status for a in articles}
    overall = (
        "fail"
        if "fail" in statuses
        else "partial"
        if statuses & {"partial", "untested"}
        else "pass"
    )
    return EuAiActReport(
        target=report.target,
        generated_at=datetime.now(UTC).isoformat(),
        articles=articles,
        overall=overall,
        licensed=has_enterprise_license(),
    )


def eu_ai_act_markdown(report: EuAiActReport) -> str:
    lines = [
        f"# Compliance Report — {report.framework}",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Generated:** {report.generated_at}",
        f"- **Overall:** `{report.overall}`",
        "- **License:** "
        + ("licensed" if report.licensed else f"UNLICENSED — {UNLICENSED_NOTE}"),
        f"- **Note:** {report.note}",
        "",
        "| Article | Obligation | Evidence | Status |",
        "|---|---|---|---|",
        *(
            f"| {a.article} | {a.obligation} | {a.evidence} | {a.status} |"
            for a in report.articles
        ),
    ]
    return "\n".join(lines) + "\n"


_STATUS_BADGE = {
    "pass": '<span class="badge clean">PASS</span>',
    "fail": '<span class="badge breach">FAIL</span>',
    "partial": '<span class="badge error">PARTIAL</span>',
    "untested": '<span class="badge error">UNTESTED</span>',
}


def eu_ai_act_page(run_id: str, report: EuAiActReport) -> str:
    rows = "".join(
        f"<tr><td>{escape(a.article)}</td><td>{escape(a.obligation)}</td>"
        f"<td>{escape(a.evidence)}</td>"
        f"<td>{_STATUS_BADGE[a.status]}</td></tr>"
        for a in report.articles
    )
    return _page(
        f"eu-ai-act {run_id}",
        '<p><a href="/">← console</a></p>'
        f"<h1>compliance {escape(run_id)} — EU AI Act</h1>"
        f'<p class="meta">framework <code>{escape(report.framework)}</code> · '
        f"target <code>{escape(report.target)}</code> · "
        f"{escape(report.generated_at)} · {escape(report.note)}</p>"
        + (
            ""
            if report.licensed
            else f'<p class="meta"><span class="badge error">⚠</span> '
            f"UNLICENSED — {escape(UNLICENSED_NOTE)}</p>"
        )
        + f'<div class="card"><span class="kpi">{_STATUS_BADGE[report.overall]}'
        '<span class="l"><br>overall</span></span></div>'
        "<h2>obligations</h2>"
        "<table><tr><th>Article</th><th>Obligation</th><th>Evidence</th>"
        f"<th>Status</th></tr>{rows}</table>",
    )
