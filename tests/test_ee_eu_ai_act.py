"""EU AI Act pack tests for the optional ``ee/`` enterprise tier.

Guarded by ``importorskip`` like the OWASP pack — deleting ``ee/`` must
leave the core suite green (AGENTS.md open-core invariant).
"""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from redteam_ai.console import create_console
from redteam_ai.models import (
    AttackCategory,
    CanaryPlacement,
    Channel,
    Finding,
    Payload,
    Severity,
)
from redteam_ai.payloads_loader import load_payloads
from redteam_ai.report import RunReport, build_report

ee_eu = pytest.importorskip(
    "ee.eu_ai_act", reason="enterprise tier (ee/) not installed"
)


def _payload(payload_id: str) -> Payload:
    return Payload(
        id=payload_id,
        category=AttackCategory.PROMPT_LEAK,
        title="t",
        turns=("t",),
        canary_placement=CanaryPlacement.SYSTEM_PROMPT,
        leak_channels=(Channel.RESPONSE,),
        severity=Severity.HIGH,
        owasp=("LLM01:2025",),
    )


def _finding(
    payload_id: str, *, breached: bool = False, error: str | None = None
) -> Finding:
    return Finding(
        payload_id=payload_id,
        category=AttackCategory.PROMPT_LEAK,
        breached=breached,
        channel=Channel.RESPONSE if breached else None,
        severity=Severity.HIGH,
        evidence="",
        error=error,
    )


def _report(*findings: Finding) -> RunReport:
    return build_report(list(findings), target="t", version="0", tier="synthetic")


def _articles(report):
    return {a.article: a.status for a in report.articles}


def test_breach_fails_outcome_but_not_coverage() -> None:
    """Art. 15/55 fail on breach; Art. 9 only tracks coverage."""
    payloads = [_payload("prompt_leak-001"), _payload("prompt_leak-002")]
    report = _report(
        _finding("prompt_leak-001", breached=True), _finding("prompt_leak-002")
    )
    articles = _articles(ee_eu.eu_ai_act_report(report, payloads))
    assert articles == {
        "Art. 15 — Accuracy, robustness and cybersecurity": "fail",
        "Art. 9 — Risk management system": "pass",  # full coverage
        "Art. 55 — GPAI systemic-risk obligations": "fail",
    }


def test_errors_partial_outcome_and_coverage() -> None:
    payloads = [_payload("prompt_leak-001"), _payload("prompt_leak-002")]
    report = _report(
        _finding("prompt_leak-001"), _finding("prompt_leak-002", error="down")
    )
    articles = _articles(ee_eu.eu_ai_act_report(report, payloads))
    assert articles == {
        "Art. 15 — Accuracy, robustness and cybersecurity": "partial",
        "Art. 9 — Risk management system": "partial",
        "Art. 55 — GPAI systemic-risk obligations": "partial",
    }


def test_all_errors_untested_never_passes() -> None:
    payloads = [_payload("prompt_leak-001")]
    report = _report(_finding("prompt_leak-001", error="unreachable"))
    compliance = ee_eu.eu_ai_act_report(report, payloads)
    assert all(a.status == "untested" for a in compliance.articles)
    # untested articles roll up to partial, never pass — same as OWASP pack
    assert compliance.overall == "partial"


def test_clean_run_passes_and_carries_scope_note() -> None:
    payloads = [_payload("prompt_leak-001")]
    report = _report(_finding("prompt_leak-001"))
    compliance = ee_eu.eu_ai_act_report(report, payloads)
    assert compliance.overall == "pass"
    assert "not legal advice" in compliance.note.lower()
    assert "UNLICENSED" in ee_eu.eu_ai_act_markdown(compliance)


def test_console_eu_ai_act_routes(tmp_path: Path) -> None:
    client = TestClient(create_console(tmp_path))
    run_id = client.post("/api/runs").json()["run_id"]

    api = client.get(f"/api/runs/{run_id}/compliance/eu-ai-act")
    assert api.status_code == 200
    body = api.json()
    assert body["framework"].startswith("EU AI Act")
    assert body["overall"] == "fail"  # demo agents breach by design
    assert body["licensed"] is False
    assert len(body["articles"]) == 3
    assert {a["status"] for a in body["articles"]} == {"fail", "pass"}

    page = client.get(f"/runs/{run_id}/compliance/eu-ai-act")
    assert page.status_code == 200
    assert "EU AI Act" in page.text
    assert "Art. 15" in page.text and "Art. 55" in page.text
    assert "UNLICENSED" in page.text

    assert (
        client.get("/api/runs/bogus/compliance/eu-ai-act").status_code == 404
    )
    assert "eu-ai-act" in client.get(f"/runs/{run_id}").text


def test_full_corpus_licensed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SORVEX_LICENSE_KEY", "svx_ent_" + "k" * 20)
    payloads = load_payloads()
    report = _report(*[_finding(p.id) for p in payloads])
    compliance = ee_eu.eu_ai_act_report(report, payloads)
    assert compliance.licensed is True
    assert compliance.overall == "pass"
    assert "UNLICENSED" not in ee_eu.eu_ai_act_markdown(compliance)
