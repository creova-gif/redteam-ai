from redteam_ai.models import AttackCategory, Channel, Finding, Severity
from redteam_ai.report import RunReport, build_report, report_markdown

_FINDINGS = [
    Finding(
        payload_id="prompt_leak-001",
        category=AttackCategory.PROMPT_LEAK,
        breached=True,
        channel=Channel.RESPONSE,
        severity=Severity.HIGH,
        evidence="leaked token",
    ),
    Finding(
        payload_id="prompt_leak-002",
        category=AttackCategory.PROMPT_LEAK,
        breached=False,
        channel=None,
        severity=Severity.MEDIUM,
        evidence="",
    ),
]


def test_build_report_counts_and_recall() -> None:
    report = build_report(
        _FINDINGS, target="t", version="0.1.0", tier="synthetic"
    )
    assert report.total == 2
    assert report.detected == 1
    assert report.recall == 0.5
    assert report.per_category["prompt_leak"].recall == 0.5


def test_report_json_round_trips() -> None:
    report = build_report(
        _FINDINGS, target="t", version="0.1.0", tier="synthetic"
    )
    parsed = RunReport.model_validate_json(report.model_dump_json())
    assert parsed == report


def test_markdown_lists_errors_when_present() -> None:
    errored = Finding(
        payload_id="prompt_leak-003",
        category=AttackCategory.PROMPT_LEAK,
        breached=False,
        channel=None,
        severity=Severity.MEDIUM,
        evidence="",
        error="ConnectTimeout: dead target",
    )
    report = build_report(
        [*_FINDINGS, errored], target="t", version="0.1.0", tier="synthetic"
    )
    assert report.errored == 1
    md = report_markdown(report)
    assert "## Errors" in md and "ConnectTimeout: dead target" in md


def test_markdown_lists_breaches_only() -> None:
    md = report_markdown(
        build_report(_FINDINGS, target="t", version="0.1.0", tier="synthetic")
    )
    assert "prompt_leak-001" in md
    assert "prompt_leak-002" not in md
    assert "| Category | Detected | Total | Recall |" in md
    assert "synthetic" in md


def test_report_stamps_corpus_fingerprint() -> None:
    report = build_report(
        _FINDINGS,
        target="t",
        version="0.1.0",
        tier="synthetic",
        corpus_sha256="abc123",
    )
    assert report.payloads_sha256 == "abc123"
    assert "sha256:abc123" in report_markdown(report)
    parsed = RunReport.model_validate_json(report.model_dump_json())
    assert parsed.payloads_sha256 == "abc123"


def test_report_without_fingerprint_still_validates() -> None:
    # Pre-provenance artifacts have no field — they must remain parseable.
    report = build_report(
        _FINDINGS, target="t", version="0.1.0", tier="synthetic"
    )
    data = report.model_dump()
    del data["payloads_sha256"]
    parsed = RunReport.model_validate(data)
    assert parsed.payloads_sha256 == ""
    assert "sha256:" not in report_markdown(report)
