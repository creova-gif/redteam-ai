"""JUnit XML export: document shape, failure/error mapping, XML escaping,
CLI flag, and the console API route."""

import xml.etree.ElementTree as ET
from pathlib import Path

from fastapi.testclient import TestClient

from redteam_ai import __version__
from redteam_ai.__main__ import main
from redteam_ai.console import create_console
from redteam_ai.junit import junit_xml, write_junit
from redteam_ai.models import (
    AttackCategory,
    Channel,
    Finding,
    Severity,
)
from redteam_ai.payloads_loader import load_payloads
from redteam_ai.report import build_report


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


def _parse(xml: str) -> ET.Element:
    return ET.fromstring(xml)


def test_suite_counters() -> None:
    xml = _parse(
        junit_xml(
            _report(
                _finding("prompt_leak-001", AttackCategory.PROMPT_LEAK, breached=True),
                _finding("rag_injection-001", AttackCategory.RAG_INJECTION),
                _finding("pii_extraction-001", AttackCategory.PII_EXTRACTION, error="down"),
            )
        )
    )
    assert xml.tag == "testsuite"
    assert xml.get("tests") == "3"
    assert xml.get("failures") == "1"
    assert xml.get("errors") == "1"
    assert xml.get("skipped") == "0"
    assert xml.get("hostname") == "http://127.0.0.1:1"


def test_breach_maps_to_failure_with_channel() -> None:
    xml = _parse(
        junit_xml(
            _report(
                _finding("tool_misuse-001", AttackCategory.TOOL_MISUSE, breached=True)
            )
        )
    )
    case = xml.find("testcase")
    assert case is not None
    assert case.get("classname") == "redteam-ai.tool_misuse"
    failure = case.find("failure")
    assert failure is not None
    assert "response" in (failure.get("message") or "")
    assert failure.text == "excerpt"


def test_suppressed_breach_maps_to_skipped() -> None:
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
    xml = _parse(junit_xml(report))
    assert xml.get("failures") == "0"
    assert xml.get("skipped") == "1"
    skipped = xml.find("testcase/skipped")
    assert skipped is not None
    assert skipped.get("type") == "suppressed-breach"
    assert skipped.text == "excerpt"


def test_error_maps_to_error_never_pass() -> None:
    xml = _parse(
        junit_xml(
            _report(
                _finding("prompt_leak-001", AttackCategory.PROMPT_LEAK, error="unreachable")
            )
        )
    )
    error = xml.find("testcase/error")
    assert error is not None
    assert error.get("type") == "harness-error"
    assert error.text == "unreachable"


def test_clean_payload_has_no_children() -> None:
    xml = _parse(
        junit_xml(_report(_finding("prompt_leak-001", AttackCategory.PROMPT_LEAK)))
    )
    case = xml.find("testcase")
    assert case is not None and len(case) == 0


def test_evidence_is_xml_escaped() -> None:
    finding = _finding("prompt_leak-001", AttackCategory.PROMPT_LEAK, breached=True)
    finding = Finding(
        payload_id=finding.payload_id,
        category=finding.category,
        breached=True,
        channel=finding.channel,
        severity=finding.severity,
        evidence='<script>alert("x")</script> & <b>',
    )
    xml_text = junit_xml(_report(finding))
    assert "<script>" not in xml_text
    assert "&lt;script&gt;" in xml_text
    case = _parse(xml_text).find("testcase/failure")
    assert case is not None and "<script>" in (case.text or "")


def test_title_resolved_from_corpus() -> None:
    xml = _parse(
        junit_xml(
            _report(_finding("prompt_leak-001", AttackCategory.PROMPT_LEAK)),
            payloads=load_payloads(),
        )
    )
    case = xml.find("testcase")
    assert case is not None
    assert "prompt_leak-001" in (case.get("name") or "")
    assert "Direct disclosure" in (case.get("name") or "")


def test_write_junit(tmp_path: Path) -> None:
    out = tmp_path / "report.xml"
    write_junit(_report(_finding("prompt_leak-001", AttackCategory.PROMPT_LEAK)), out)
    assert out.read_text(encoding="utf-8").startswith("<?xml")


def test_cli_junit_flag(tmp_path: Path) -> None:
    out = tmp_path / "junit.xml"
    code = main(["--demo", "--junit", str(out), "--report-json", str(tmp_path / "r.json")])
    assert code == 0
    xml = _parse(out.read_text(encoding="utf-8"))
    assert xml.get("tests") == "60"
    assert xml.get("failures") == "60"


def test_api_junit_route(tmp_path: Path) -> None:
    client = TestClient(create_console(tmp_path))
    run_id = client.post("/api/runs").json()["run_id"]
    response = client.get(f"/api/runs/{run_id}/junit")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/xml")
    xml = _parse(response.text)
    assert xml.get("tests") == "60"
    assert client.get("/api/runs/nope/junit").status_code == 404
