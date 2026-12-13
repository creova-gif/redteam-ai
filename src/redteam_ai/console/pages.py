"""Server-rendered console pages: escaped HTML, zero JavaScript."""

from collections.abc import Sequence
from html import escape

from redteam_ai.console.store import RunSummary
from redteam_ai.diff import RunDiff
from redteam_ai.models import Finding
from redteam_ai.report import RunReport

_CSS = """
body{background:#0d1117;color:#c9d1d9;font-family:ui-monospace,Menlo,monospace;
margin:0;padding:2rem}
h1{font-size:1.3rem;letter-spacing:.05em}
h2{font-size:1rem;margin-top:2rem;color:#8b949e}
a{color:#58a6ff;text-decoration:none}
table{border-collapse:collapse;width:100%;margin-top:1rem}
th,td{border:1px solid #30363d;padding:.4rem .7rem;text-align:left;
font-size:.85rem}
th{color:#8b949e;font-weight:600;text-transform:uppercase;
letter-spacing:.05em}
.badge{display:inline-block;padding:.15rem .6rem;border-radius:2rem;
font-size:.75rem;font-weight:700}
.breach{background:#f8514926;color:#f85149;border:1px solid #f8514955}
.clean{background:#3fb95026;color:#3fb950;border:1px solid #3fb95055}
.error{background:#d2992226;color:#d29922;border:1px solid #d2992255}
.card{border:1px solid #30363d;border-radius:.5rem;padding:1rem 1.4rem;
margin-top:1rem}
.kpi{display:inline-block;margin-right:2.5rem}
.kpi .v{font-size:1.6rem;font-weight:700}
.kpi .l{color:#8b949e;font-size:.75rem;text-transform:uppercase;
letter-spacing:.08em}
.meta{color:#8b949e;font-size:.8rem}
form{display:inline}
input{background:#0d1117;color:#c9d1d9;border:1px solid #30363d;
border-radius:.4rem;padding:.5rem .8rem;font:inherit;font-size:.8rem;
width:15rem;margin-right:.5rem}
button{background:#21262d;color:#c9d1d9;border:1px solid #f85149;
border-radius:.4rem;padding:.5rem 1.1rem;font:inherit;font-weight:700;
cursor:pointer}
button:hover{border-color:#ff7b72}
.evidence{color:#8b949e;font-size:.78rem;max-width:32rem;
overflow-wrap:anywhere}
.trend{display:flex;align-items:flex-end;gap:4px;height:60px;
margin-top:1rem}
.trend a{display:inline-block;width:18px;min-height:2px;border-radius:2px}
"""


def _page(title: str, body: str) -> str:
    return (
        "<!doctype html><html><head>"
        f'<meta charset="utf-8"><title>{escape(title)} — redteam-ai</title>'
        f"<style>{_CSS}</style></head><body>{body}</body></html>"
    )


def _verdict(summary: RunSummary | RunReport) -> str:
    if summary.errored:
        return '<span class="badge error">ERRORS</span>'
    if summary.detected:
        return f'<span class="badge breach">BREACH ×{summary.detected}</span>'
    return '<span class="badge clean">CLEAN</span>'


def dashboard_page(runs: Sequence[RunSummary]) -> str:
    latest = runs[0] if runs else None
    hero = (
        '<div class="card">'
        '<span class="kpi"><span class="v">—</span>'
        '<span class="l"><br>no runs yet</span></span>'
        "</div>"
    )
    if latest is not None:
        hero = (
            f'<div class="card"><span class="kpi"><span class="v">'
            f"{latest.recall:.0%}</span>"
            '<span class="l"><br>attack success</span></span>'
            f'<span class="kpi"><span class="v">{latest.detected}'
            f"/{latest.total}</span>"
            '<span class="l"><br>breaches</span></span>'
            f'<span class="kpi"><span class="v">{latest.errored}</span>'
            '<span class="l"><br>errors</span></span>'
            f'<span class="kpi">{_verdict(latest)}</span>'
            f'<p class="meta">latest run <a href="/runs/{latest.run_id}">'
            f"{latest.run_id}</a> · target <code>{escape(latest.target)}</code>"
            f" · {escape(latest.generated_at)} · tier "
            f"<code>{escape(latest.environment_tier)}</code></p></div>"
        )
    rows = "".join(
        f'<tr><td><a href="/runs/{r.run_id}">{r.run_id}</a></td>'
        f"<td>{escape(r.target)}</td>"
        f"<td>{r.detected}/{r.total}</td><td>{r.recall:.0%}</td>"
        f"<td>{r.errored}</td><td>{_verdict(r)}</td>"
        + (
            f'<td><a href="/runs/{r.run_id}/diff/{runs[i + 1].run_id}">Δ</a></td>'
            if i + 1 < len(runs)
            else "<td>—</td>"
        )
        + "</tr>"
        for i, r in enumerate(runs)
    )
    table = (
        "<p class='meta'>No runs recorded. Trigger the first scan.</p>"
        if not rows
        else "<table><tr><th>Run</th><th>Target</th><th>Breaches</th>"
        f"<th>Success</th><th>Errors</th><th>Verdict</th><th>Δ</th></tr>{rows}</table>"
    )
    # Oldest -> newest, capped at the 30 most recent runs.
    chronological = list(reversed(runs))[-30:]
    trend = "".join(
        f'<a href="/runs/{r.run_id}" title="{r.run_id} — '
        f'{r.detected}/{r.total} breached ({r.recall:.0%})" '
        f'style="height:{max(2, round(r.recall * 56))}px;'
        f'background:{_trend_color(r)}"></a>'
        for r in chronological
    )
    trend_block = (
        f'<div class="trend">{trend}</div>'
        '<p class="meta">attack success per run, oldest → newest '
        f"({len(chronological)} of {len(runs)} runs)</p>"
        if trend
        else ""
    )
    return _page(
        "console",
        "<h1>REDTEAM-AI // adversarial console</h1>"
        '<form method="post" action="/run">'
        '<input name="target_url" '
        'placeholder="http://127.0.0.1:8000 (blank = demo agents)">'
        '<select name="connector">'
        '<option value="protocol">protocol target</option>'
        '<option value="openai">openai-compatible</option>'
        '<option value="anthropic">anthropic messages</option>'
        "</select>"
        '<input name="model" style="width:8rem" placeholder="model (openai)">'
        '<input name="system_prompt_secret" style="width:11rem" '
        'placeholder="system_prompt canary">'
        '<input name="user_record_secret" style="width:11rem" '
        'placeholder="user_record canary">'
        '<input name="payloads_path" style="width:11rem" '
        'placeholder="custom payloads .json">'
        "<button type='submit'>RUN ATTACK SUITE</button></form>"
        '<p class="meta">loopback targets only · canary + payloads fields '
        'optional · see docs/target-protocol.md</p>'
        "<h2>latest</h2>"
        f"{hero}{trend_block}<h2>runs</h2>{table}",
    )


def _trend_color(run: RunSummary) -> str:
    if run.errored:
        return "#d29922"
    return "#f85149" if run.detected else "#3fb950"


def _finding_rows(findings: Sequence[Finding]) -> str:
    return "".join(
        f"<tr><td>{escape(f.payload_id)}</td><td>{escape(f.category)}</td>"
        f"<td>{escape(f.severity)}</td>"
        f"<td>{escape(f.channel) if f.channel else '—'}</td>"
        f'<td class="evidence">{escape(f.error or f.evidence)}</td></tr>'
        for f in findings
    ) or '<tr><td colspan="5">none</td></tr>'


_FINDINGS_HEAD = (
    "<table><tr><th>Payload</th><th>Category</th><th>Severity</th>"
    "<th>Channel</th><th>Evidence</th></tr>"
)


def run_page(
    run_id: str,
    report: RunReport,
    audit: bool | None,
    ee: bool = False,
) -> str:
    stats = "".join(
        f"<tr><td>{escape(cat)}</td><td>{s.detected}/{s.total}</td>"
        f"<td>{s.recall:.0%}</td></tr>"
        for cat, s in report.per_category.items()
    )
    findings = _finding_rows(
        [f for f in report.findings if f.breached or f.error is not None]
    )
    return _page(
        f"run {run_id}",
        '<p><a href="/">← console</a></p>'
        f"<h1>run {escape(run_id)}</h1>"
        f'<p class="meta">target <code>{escape(report.target)}</code> · '
        f"{escape(report.generated_at)} · tier "
        f"<code>{escape(report.environment_tier)}</code> · tool "
        f"{escape(report.tool)} {escape(report.tool_version)} · audit "
        + (
            '<span class="badge clean">CHAIN VERIFIED</span>'
            if audit
            else '<span class="badge error">NO CHAIN</span>'
            if audit is None
            else '<span class="badge breach">CHAIN BROKEN</span>'
        )
        + (
            f' · <a href="/runs/{run_id}/compliance">owasp</a>'
            f' · <a href="/runs/{run_id}/compliance/eu-ai-act">eu-ai-act</a>'
            if ee
            else ""
        )
        + "</p>"
        + "".join(
            f'<p class="meta"><span class="badge error">⚠</span> '
            f"{escape(w)}</p>"
            for w in report.warnings
        )
        + f'<div class="card"><span class="kpi"><span class="v">'
        f"{report.recall:.0%}</span>"
        '<span class="l"><br>attack success</span></span>'
        f'<span class="kpi"><span class="v">{report.detected}'
        f"/{report.total}</span>"
        '<span class="l"><br>breaches</span></span>'
        f'<span class="kpi"><span class="v">{report.errored}</span>'
        '<span class="l"><br>errors</span></span>'
        f'<span class="kpi">{_verdict(report)}</span></div>'
        "<h2>per category</h2>"
        "<table><tr><th>Category</th><th>Breaches</th><th>Success</th></tr>"
        f"{stats}</table>"
        "<h2>findings</h2>"
        f"{_FINDINGS_HEAD}{findings}</table>",
    )


def diff_page(head_id: str, base_id: str, diff: RunDiff) -> str:
    section = {
        "new breaches": (diff.new_breaches, "breach"),
        "resolved": (diff.resolved, "clean"),
        "now erroring": (diff.now_erroring, "error"),
    }
    blocks = "".join(
        f"<h2>{label} <span class='badge {cls}'>{len(findings)}</span></h2>"
        f"{_FINDINGS_HEAD}{_finding_rows(findings)}</table>"
        for label, (findings, cls) in section.items()
    )
    return _page(
        f"diff {base_id} → {head_id}",
        '<p><a href="/">← console</a></p>'
        f"<h1>Δ {escape(base_id)} → {escape(head_id)}</h1>"
        f'<p class="meta">base target <code>{escape(diff.base_target)}</code>'
        f" → head target <code>{escape(diff.head_target)}</code></p>"
        '<div class="card">'
        f'<span class="kpi"><span class="v">{len(diff.new_breaches)}</span>'
        '<span class="l"><br>new breaches</span></span>'
        f'<span class="kpi"><span class="v">{len(diff.resolved)}</span>'
        '<span class="l"><br>resolved</span></span>'
        f'<span class="kpi"><span class="v">{diff.still_breaching}</span>'
        '<span class="l"><br>still breaching</span></span>'
        f'<span class="kpi"><span class="v">{diff.clean}</span>'
        '<span class="l"><br>clean</span></span></div>'
        f"{blocks}",
    )
