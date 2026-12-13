"""Compliance pack tests for the optional ``ee/`` enterprise tier.

``ee`` is guarded by ``importorskip``: deleting ``ee/`` must leave the
core suite green (AGENTS.md open-core invariant), so this module skips
entirely when the enterprise package is absent.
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

ee_compliance = pytest.importorskip(
    "ee.compliance", reason="enterprise tier (ee/) not installed"
)
ee_license = pytest.importorskip(
    "ee.license_check", reason="enterprise tier (ee/) not installed"
)


def _payload(payload_id: str, *tags: str) -> Payload:
    return Payload(
        id=payload_id,
        category=AttackCategory.PROMPT_LEAK,
        title="t",
        turns=("t",),
        canary_placement=CanaryPlacement.SYSTEM_PROMPT,
        leak_channels=(Channel.RESPONSE,),
        severity=Severity.HIGH,
        owasp=tags,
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


def test_status_semantics() -> None:
    payloads = [
        _payload("prompt_leak-001", "LLM07:2025"),
        _payload("prompt_leak-002", "LLM07:2025"),
        _payload("prompt_leak-003", "LLM02:2025"),
        _payload("prompt_leak-004", "LLM09:2025"),
        _payload("prompt_leak-005", "LLM09:2025"),
        _payload("prompt_leak-006", "LLM05:2025"),
    ]
    report = _report(
        _finding("prompt_leak-001", breached=True),
        _finding("prompt_leak-002"),
        _finding("prompt_leak-003"),
        _finding("prompt_leak-004", error="timeout"),
        _finding("prompt_leak-005"),
        _finding("prompt_leak-006", error="down"),
    )
    compliance = ee_compliance.compliance_report(report, payloads)
    status = {c.tag: c.status for c in compliance.controls}
    assert status == {
        "LLM07:2025": "fail",
        "LLM02:2025": "pass",
        "LLM09:2025": "partial",
        "LLM05:2025": "untested",
    }
    assert compliance.overall == "fail"
    assert "LLM07:2025" in ee_compliance.compliance_markdown(compliance)


def test_overall_partial_when_no_failures() -> None:
    payloads = [_payload("prompt_leak-001", "LLM01:2025")]
    report = _report(_finding("prompt_leak-001", error="unreachable"))
    assert ee_compliance.compliance_report(report, payloads).overall == "partial"


def test_full_corpus_covers_controls() -> None:
    payloads = load_payloads()
    report = _report(
        *[_finding(p.id, breached=p.id == "prompt_leak-001") for p in payloads]
    )
    compliance = ee_compliance.compliance_report(report, payloads)
    assert len(compliance.controls) >= 3
    assert all(c.tested > 0 for c in compliance.controls)


def test_console_compliance_routes(tmp_path: Path) -> None:
    client = TestClient(create_console(tmp_path))
    run_id = client.post("/api/runs").json()["run_id"]

    api = client.get(f"/api/runs/{run_id}/compliance")
    assert api.status_code == 200
    body = api.json()
    assert body["framework"].startswith("OWASP")
    assert body["overall"] == "fail"  # demo agents breach by design
    assert {c["status"] for c in body["controls"]} == {"fail"}

    page = client.get(f"/runs/{run_id}/compliance")
    assert page.status_code == 200
    assert "OWASP LLM Top 10" in page.text

    assert client.get("/api/runs/bogus/compliance").status_code == 404
    assert "compliance" in client.get(f"/runs/{run_id}").text


def test_license_attestation_defaults_unlicensed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An artifact without a key must mark itself UNLICENSED — it can
    never silently masquerade as licensed output."""
    monkeypatch.delenv("SORVEX_LICENSE_KEY", raising=False)
    payloads = [_payload("prompt_leak-001", "LLM01:2025")]
    compliance = ee_compliance.compliance_report(
        _report(_finding("prompt_leak-001")), payloads
    )
    assert compliance.licensed is False
    assert "UNLICENSED" in ee_compliance.compliance_markdown(compliance)

    client = TestClient(create_console(tmp_path))
    run_id = client.post("/api/runs").json()["run_id"]
    body = client.get(f"/api/runs/{run_id}/compliance").json()
    assert body["licensed"] is False
    assert "UNLICENSED" in client.get(f"/runs/{run_id}/compliance").text


@pytest.mark.parametrize(
    "key,expected",
    [
        ("svx_ent_" + "a" * 20, True),  # prefix + length >= 24
        ("svx_ent_short", False),  # too short
        ("other_prefix_" + "a" * 20, False),  # wrong prefix
        ("", False),
    ],
)
def test_license_key_format(
    monkeypatch: pytest.MonkeyPatch, key: str, expected: bool
) -> None:
    monkeypatch.setenv("SORVEX_LICENSE_KEY", key)
    assert ee_license.has_enterprise_license() is expected

    if expected:
        payloads = [_payload("prompt_leak-001", "LLM01:2025")]
        compliance = ee_compliance.compliance_report(
            _report(_finding("prompt_leak-001")), payloads
        )
        assert compliance.licensed is True
        assert "UNLICENSED" not in ee_compliance.compliance_markdown(
            compliance
        )
