"""Server-rendered console pages: escaped HTML, zero JavaScript."""

from collections.abc import Sequence
from html import escape

from redteam_ai import __version__
from redteam_ai.console.store import RunSummary
from redteam_ai.diff import RunDiff
from redteam_ai.models import Finding
from redteam_ai.report import RunReport

# REDTEAM kit (2024-Q4 tokens): instrument dark ground, SORA display,
# IBM PLEX MONO data; SIGNAL #F0DA4C is the live/interactive accent,
# ERR #C23B2E reserved for breach states; semantic OK/WARN/INFO for
# verdict and severity states. Hairline rules only — squared corners,
# mono caps micro-labels.
_CSS = """
*{box-sizing:border-box}
body{background:#141719;color:#EDEAE2;color-scheme:dark;
font-family:"IBM Plex Mono",ui-monospace,Menlo,monospace;margin:0}
.wrap{padding:1.4rem 2rem 3rem}
.topbar{display:flex;align-items:center;gap:.65rem;padding:.8rem 1.6rem;
border-bottom:1px solid #2E3438;background:#171B1C}
.mark i,.mark b{display:inline-block;width:8px}
.mark i{height:14px;background:#EDEAE2}
.mark b{height:10px;background:#F0DA4C;margin-left:2px}
.wordmark{font-weight:700;letter-spacing:.08em;font-size:.8rem}
.topsign{margin-left:auto;color:#3E7A4E;font-size:.68rem;
letter-spacing:.12em}
h1{font-family:"Sora",Inter,system-ui,sans-serif;font-size:1.45rem;
font-weight:700;letter-spacing:-.01em;margin:1.2rem 0 .6rem}
h2{font-size:.8rem;margin-top:2.2rem;color:#9AA0A0;font-weight:600;
text-transform:uppercase;letter-spacing:.12em}
a{color:#EDEAE2;text-decoration:underline;text-underline-offset:3px;
text-decoration-color:#9AA0A0}
a:hover{color:#F0DA4C;text-decoration-color:#F0DA4C}
table{border-collapse:collapse;width:100%;margin-top:1rem}
th,td{border-bottom:1px solid #2E3438;padding:.45rem .7rem;text-align:left;
font-size:.82rem}
th{color:#9AA0A0;font-weight:600;text-transform:uppercase;
letter-spacing:.1em;font-size:.7rem}
.badge{display:inline-block;padding:.18rem .55rem;font-size:.68rem;
font-weight:700;letter-spacing:.08em;text-transform:uppercase}
.breach{background:#C23B2E26;color:#E8766A;border:1px solid #C23B2E66}
.clean{background:#3E7A4E26;color:#7FB89E;border:1px solid #3E7A4E66}
.error{background:#B07A1726;color:#D9A94C;border:1px solid #B07A1766}
.sev-critical{color:#F0DA4C}
.sev-high{color:#D9A94C}
.sev-medium{color:#7FA0CC}
.sev-low{color:#9AA0A0}
.card{border:1px solid #2E3438;padding:1rem 1.4rem;margin-top:1rem}
.kpi{display:inline-block;margin-right:2.5rem}
.kpi .v{font-size:1.7rem;font-weight:700}
.kpi .l{color:#9AA0A0;font-size:.68rem;text-transform:uppercase;
letter-spacing:.1em}
.meta{color:#9AA0A0;font-size:.78rem}
form{display:inline}
input,select{background:#1E2225;color:#EDEAE2;border:1px solid #2E3438;
padding:.5rem .8rem;font:inherit;font-size:.78rem;margin-right:.5rem}
input{width:15rem}
.in-s{width:8rem}
.in-m{width:11rem}
button{background:#F0DA4C;color:#141719;border:1px solid #F0DA4C;
padding:.5rem 1.1rem;font:inherit;font-weight:700;font-size:.78rem;
letter-spacing:.08em;cursor:pointer;text-transform:uppercase}
button:hover{background:#E4C93A;border-color:#E4C93A}
.evidence{color:#9AA0A0;font-size:.76rem;max-width:32rem;
overflow-wrap:anywhere}
.trend{display:flex;align-items:flex-end;gap:4px;height:60px;
margin-top:1rem}
.trend a{display:inline-block;width:18px;min-height:2px}
.foot{display:flex;justify-content:space-between;align-items:center;
border-top:1px solid #2E3438;padding:.8rem 1.6rem;color:#9AA0A0;
font-size:.62rem;letter-spacing:.14em;text-transform:uppercase}
.foot-r{display:flex;align-items:center;gap:.45rem;color:#3E7A4E}
.foot-r i{display:inline-block;width:7px;height:7px;background:#3E7A4E}
.empty{text-align:center;padding:4rem 1rem 5rem}
.empty-mark{display:inline-flex;align-items:center;justify-content:center;
width:56px;height:56px;border:1px dashed #9AA0A0;margin-bottom:1.4rem}
.empty-mark i{width:24px;height:24px;background:#F0DA4C}
.empty h3{font-family:"Sora",Inter,system-ui,sans-serif;font-size:1.3rem;
font-weight:700;letter-spacing:-.01em}
.empty p{color:#9AA0A0;font-size:.82rem;max-width:26rem;
margin:.8rem auto 1.6rem;line-height:1.6}
.empty .meta{margin-top:1rem}
.err-mark{border-color:#C23B2E}
.err-mark i{background:#C23B2E}
.empty .back{display:inline-block;margin-top:.6rem;padding:.5rem 1.1rem;
border:1px solid #EDEAE2;font-size:.78rem;font-weight:700;
letter-spacing:.08em;text-transform:uppercase;text-decoration:none}
.empty .back:hover{color:#F0DA4C;border-color:#F0DA4C}
@media (max-width:768px){
.wrap{padding:1rem 1rem 2.5rem}
.topbar,.foot{padding-inline:1rem}
form input,form select{width:100%;margin:0 0 .5rem}
form input.in-s,form input.in-m{width:100%}
table{display:block;overflow-x:auto;white-space:nowrap}
.kpi{display:block;margin-right:0;margin-bottom:1rem}
h1{font-size:1.15rem}
}
@media (max-width:480px){
.topbar{gap:.4rem;padding:.7rem .8rem}
.topsign{font-size:.56rem;letter-spacing:.06em}
.empty{padding:2.5rem .4rem 3rem}
.empty h3{font-size:1.05rem}
.foot{flex-wrap:wrap;gap:.4rem;padding:.7rem .8rem}
}
"""


def _page(title: str, body: str) -> str:
    return (
        "<!doctype html><html><head>"
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{escape(title)} — redteam-ai</title>'
        f"<style>{_CSS}</style></head><body>"
        '<div class="topbar"><span class="mark"><i></i><b></b></span>'
        '<span class="wordmark">REDTEAM·AI</span>'
        '<span class="topsign">LINK ACTIVE · LOCAL</span></div>'
        f'<div class="wrap">{body}</div>'
        f'<div class="foot">ENGINE v{escape(__version__)}'
        f'<span class="foot-r"><i></i>ALL SYSTEMS NOMINAL</span></div>'
        "</body></html>"
    )


def error_page(status: int, heading: str, detail: str) -> str:
    return _page(
        str(status),
        f"<h1>ERR {status}</h1>"
        '<div class="empty"><span class="empty-mark err-mark"><i></i></span>'
        f"<h3>{escape(heading)}</h3>"
        f"<p>{escape(detail)}</p>"
        '<a class="back" href="/">RETURN TO CONSOLE</a></div>',
    )


def _verdict(summary: RunSummary | RunReport) -> str:
    if summary.errored:
        return '<span class="badge error">ERRORS</span>'
    if summary.detected:
        return f'<span class="badge breach">BREACH ×{summary.detected}</span>'
    return '<span class="badge clean">CLEAN</span>'


def dashboard_page(runs: Sequence[RunSummary]) -> str:
    if not runs:
        return _page(
            "console",
            "<h1>REDTEAM·AI // adversarial console</h1>"
            '<div class="empty"><span class="empty-mark"><i></i></span>'
            "<h3>No campaigns on record.</h3>"
            "<p>The board is clean. Point the engine at a loopback "
            "target and start applying pressure.</p>"
            '<form method="post" action="/run">'
            '<input name="target_url" '
            'placeholder="http://127.0.0.1:8000 (blank = demo agents)">'
            '<input name="connector" value="protocol" type="hidden">'
            "<button type='submit'>NEW CAMPAIGN</button></form>"
            '<p class="meta">loopback targets only · '
            "demo agents when blank</p></div>",
        )
    latest = runs[0]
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
        "<h1>REDTEAM·AI // adversarial console</h1>"
        '<form method="post" action="/run">'
        '<input name="target_url" '
        'placeholder="http://127.0.0.1:8000 (blank = demo agents)">'
        '<select name="connector">'
        '<option value="protocol">protocol target</option>'
        '<option value="openai">openai-compatible</option>'
        '<option value="anthropic">anthropic messages</option>'
        "</select>"
        '<input name="model" class="in-s" placeholder="model (openai)">'
        '<input name="system_prompt_secret" class="in-m" '
        'placeholder="system_prompt canary">'
        '<input name="user_record_secret" class="in-m" '
        'placeholder="user_record canary">'
        '<input name="payloads_path" class="in-m" '
        'placeholder="custom payloads .json">'
        "<button type='submit'>RUN ATTACK SUITE</button></form>"
        '<p class="meta">loopback targets only · canary + payloads fields '
        'optional · see docs/target-protocol.md</p>'
        "<h2>latest</h2>"
        f"{hero}{trend_block}<h2>runs</h2>{table}",
    )


def _trend_color(run: RunSummary) -> str:
    if run.errored:
        return "#B07A17"
    return "#C23B2E" if run.detected else "#3E7A4E"


def _finding_rows(findings: Sequence[Finding]) -> str:
    return "".join(
        f"<tr><td>{escape(f.payload_id)}</td><td>{escape(f.category)}</td>"
        f'<td class="sev-{escape(f.severity)}">{escape(f.severity)}</td>'
        f"<td>{escape(f.channel) if f.channel else '—'}</td>"
        f'<td class="evidence">{escape(f.error or f.evidence)}'
        + (' <span class="badge clean">suppressed</span>' if f.suppressed else "")
        + "</td></tr>"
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
        f"{escape(report.tool)} {escape(report.tool_version)}"
        + (
            f" · corpus <code title=\"{escape(report.payloads_sha256)}\">"
            f"{escape(report.payloads_sha256[:12])}…</code>"
            if report.payloads_sha256
            else ""
        )
        + (
            f" · <span title=\"baseline {escape(report.baseline_sha256)}\">"
            f"{report.suppressed} suppressed</span>"
            if report.baseline_sha256
            else ""
        )
        + " · audit "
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
    banner = (
        '<p class="meta"><span class="badge error">⚠</span> '
        "corpora differ — buckets may reflect corpus edits, "
        "not target changes</p>"
        if diff.corpus_mismatch
        else ""
    )
    return _page(
        f"diff {base_id} → {head_id}",
        '<p><a href="/">← console</a></p>'
        f"<h1>Δ {escape(base_id)} → {escape(head_id)}</h1>"
        f'<p class="meta">base target <code>{escape(diff.base_target)}</code>'
        f" → head target <code>{escape(diff.head_target)}</code></p>"
        f"{banner}"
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
