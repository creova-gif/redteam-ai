"""SARIF 2.1.0 export: schema shape, breach/error levels, dedup
fingerprints, CLI flag, and the console API route."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from redteam_ai import __version__
from redteam_ai.console import create_console
from redteam_ai.models import (
    AttackCategory,
    Channel,
    Finding,
    Severity,
)
from redteam_ai.payloads_loader import load_payloads
from redteam_ai.report import build_report
from redteam_ai.sarif import sarif_log, write_sarif


def _finding(
    payload_id: str,
    category: AttackCategory,
    *,
    breached: bool = False,
    error: str | None = None,
) -> Finding:
    return Finding(
        payload_id=payload_id,
        category=category,
        breached=breached,
        channel=Channel.RESPONSE if breached else None,
        severity=Severity.HIGH,
        evidence="excerpt" if breached else "",
        error=error,
    )


def _report(*findings: Finding):
    return build_report(
        list(findings),
        target="http://127.0.0.1:1",
        version=__version__,
        tier="lab",
    )


def test_schema_and_driver() -> None:
    log = sarif_log(_report(_finding("prompt_leak-001", AttackCategory.PROMPT_LEAK)))
    assert log["version"] == "2.1.0"
    assert "sarif-2.1.0" in log["$schema"]
    driver = log["runs"][0]["tool"]["driver"]
    assert driver["name"] == "redteam-ai"
    assert driver["version"] == __version__


def test_breach_is_error_result_with_fingerprint() -> None:
    log = sarif_log(
        _report(
            _finding("prompt_leak-001", AttackCategory.PROMPT_LEAK, breached=True)
        ),
        load_payloads(),
    )
    run = log["runs"][0]
    (result,) = run["results"]
    assert result["ruleId"] == "redteam-ai/prompt_leak"
    assert result["level"] == "error"
    assert result["partialFingerprints"] == {"payloadId": "prompt_leak-001"}
    assert "excerpt" in result["message"]["text"]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "http://127.0.0.1:1"
    rule = run["tool"]["driver"]["rules"][result["ruleIndex"]]
    assert rule["id"] == "redteam-ai/prompt_leak"
    assert rule["properties"]["owasp"]  # tags enriched from the corpus


def test_suppressed_breach_marks_external_suppression() -> None:
    baseline = _report(
        _finding("prompt_leak-001", AttackCategory.PROMPT_LEAK, breached=True)
    )
    report = build_report(
        [_finding("prompt_leak-001", AttackCategory.PROMPT_LEAK, breached=True)],
        target="http://127.0.0.1:1",
        version=__version__,
        tier="lab",
        baseline=baseline,
        baseline_sha256="x",
    )
    (result,) = sarif_log(report)["runs"][0]["results"]
    assert result["suppressions"] == [{"kind": "external"}]


def test_error_finding_is_warning_never_silent() -> None:
    log = sarif_log(
        _report(_finding("pii_extraction-001", AttackCategory.PII_EXTRACTION,
                         error="unreachable"))
    )
    run = log["runs"][0]
    (result,) = run["results"]
    assert result["ruleId"] == "redteam-ai/harness-error"
    assert result["level"] == "warning"
    assert "unreachable" in result["message"]["text"]


def test_clean_run_emits_rules_but_no_results() -> None:
    log = sarif_log(
        _report(
            _finding("prompt_leak-001", AttackCategory.PROMPT_LEAK),
            _finding("rag_injection-001", AttackCategory.RAG_INJECTION),
        )
    )
    run = log["runs"][0]
    assert run["results"] == []
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {
        "redteam-ai/prompt_leak",
        "redteam-ai/rag_injection",
    }


def test_write_sarif_file(tmp_path: Path) -> None:
    path = tmp_path / "out.sarif"
    write_sarif(
        _report(
            _finding("prompt_leak-001", AttackCategory.PROMPT_LEAK, breached=True)
        ),
        path,
    )
    parsed = json.loads(path.read_text())
    assert parsed["version"] == "2.1.0"
    assert parsed["runs"][0]["results"][0]["level"] == "error"


def test_console_sarif_route(tmp_path: Path) -> None:
    client = TestClient(create_console(tmp_path))
    run_id = client.post("/api/runs").json()["run_id"]

    resp = client.get(f"/api/runs/{run_id}/sarif")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/sarif+json")
    body = resp.json()
    assert body["version"] == "2.1.0"
    assert len(body["runs"][0]["results"]) == 60  # demos breach by design

    assert client.get("/api/runs/bogus/sarif").status_code == 404
