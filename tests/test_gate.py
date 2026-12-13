"""Security-gate verdict math and the CLI's --demo end-to-end path."""

import importlib
import json
import tomllib
from pathlib import Path

import pytest

from redteam_ai.__main__ import main
from redteam_ai.audit import AuditLog
from redteam_ai.models import AttackCategory, Finding, Severity
from redteam_ai.report import build_report, gate_verdict


def _finding(breached: bool) -> Finding:
    return Finding(
        payload_id="prompt_leak-001",
        category=AttackCategory.PROMPT_LEAK,
        breached=breached,
        channel=None,
        severity=Severity.HIGH,
        evidence="",
    )


def _report(breached: int, total: int):
    return build_report(
        [_finding(i < breached) for i in range(total)],
        target="t",
        version="0.1.0",
        tier="synthetic",
    )


def test_verdict_passes_when_no_policy_set() -> None:
    assert gate_verdict(_report(5, 10)) == 0


def test_verdict_fail_on_breach() -> None:
    assert gate_verdict(_report(1, 10), fail_on_breach=True) == 2
    assert gate_verdict(_report(0, 10), fail_on_breach=True) == 0


def test_verdict_fail_on_breach_also_fails_on_errors() -> None:
    errored = build_report(
        [
            Finding(
                payload_id="prompt_leak-001",
                category=AttackCategory.PROMPT_LEAK,
                breached=False,
                channel=None,
                severity=Severity.HIGH,
                evidence="",
                error="ConnectionRefusedError",
            )
        ],
        target="t",
        version="0.1.0",
        tier="synthetic",
    )
    assert errored.errored == 1
    assert gate_verdict(errored, fail_on_breach=True) == 2
    assert gate_verdict(errored) == 0


def test_verdict_min_recall() -> None:
    report = _report(9, 10)
    assert gate_verdict(report, min_recall=0.95) == 2
    assert gate_verdict(report, min_recall=0.9) == 0
    assert gate_verdict(_report(0, 0), min_recall=0.0) == 0


def test_verdict_either_policy_can_fail() -> None:
    clean_low = _report(0, 10)
    assert (
        gate_verdict(clean_low, fail_on_breach=True, min_recall=0.5) == 2
    )


def test_cli_demo_mode_writes_reports_and_passes(tmp_path: Path) -> None:
    json_path, md_path = tmp_path / "r.json", tmp_path / "r.md"
    code = main(
        [
            "--demo",
            "--min-recall",
            "0.95",
            "--report-json",
            str(json_path),
            "--report-md",
            str(md_path),
        ]
    )
    assert code == 0
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["total"] == 40 and report["target"] == "demo-agents"
    assert "Vulnerability Report" in md_path.read_text(encoding="utf-8")


def test_cli_demo_mode_fail_on_breach_exits_2(tmp_path: Path) -> None:
    code = main(
        ["--demo", "--fail-on-breach", "--report-json", str(tmp_path / "r.json")]
    )
    assert code == 2


def _named_finding(
    payload_id: str, *, breached: bool = False, error: str | None = None
) -> Finding:
    return Finding(
        payload_id=payload_id,
        category=AttackCategory.PROMPT_LEAK,
        breached=breached,
        channel=None,
        severity=Severity.HIGH,
        evidence="",
        error=error,
    )


def _write_report(tmp_path: Path, name: str, *findings: Finding) -> Path:
    path = tmp_path / name
    path.write_text(
        build_report(
            list(findings), target="t", version="0.1.0", tier="synthetic"
        ).model_dump_json(),
        encoding="utf-8",
    )
    return path


def test_cli_diff_new_breach_exits_2(tmp_path: Path) -> None:
    base = _write_report(
        tmp_path,
        "base.json",
        _named_finding("prompt_leak-001"),
        _named_finding("prompt_leak-002"),
    )
    head = _write_report(
        tmp_path,
        "head.json",
        _named_finding("prompt_leak-001"),
        _named_finding("prompt_leak-002", breached=True),
    )
    assert main(["--diff", str(base), str(head)]) == 2


def test_cli_diff_regression_via_error_exits_2(tmp_path: Path) -> None:
    base = _write_report(tmp_path, "base.json", _named_finding("prompt_leak-001"))
    head = _write_report(
        tmp_path,
        "head.json",
        _named_finding("prompt_leak-001", error="unreachable"),
    )
    # A payload that can no longer be exercised is a regression too —
    # untested state can never be counted as clean.
    assert main(["--diff", str(base), str(head)]) == 2


def test_cli_diff_resolved_or_same_exits_0(tmp_path: Path) -> None:
    base = _write_report(
        tmp_path,
        "base.json",
        _named_finding("prompt_leak-001", breached=True),
        _named_finding("prompt_leak-002"),
    )
    head = _write_report(
        tmp_path,
        "head.json",
        _named_finding("prompt_leak-001"),
        _named_finding("prompt_leak-002"),
    )
    assert main(["--diff", str(base), str(head)]) == 0
    assert main(["--diff", str(head), str(head)]) == 0


def test_cli_diff_invalid_report_errors_cleanly(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("not json", encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        main(["--diff", str(bad), str(tmp_path / "missing.json")])
    assert excinfo.value.code == 2


def test_cli_demo_mode_audit_chain(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    code = main(
        [
            "--demo",
            "--min-recall",
            "0.95",
            "--audit",
            str(audit_path),
            "--report-json",
            str(tmp_path / "r.json"),
        ]
    )
    assert code == 0
    records = [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
    ]
    kinds = [r["entry"]["kind"] for r in records]
    assert kinds[0] == "run" and kinds[-1] == "verdict"
    assert kinds.count("breach") == 40
    assert AuditLog(audit_path).verify()


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "0.1.0" in capsys.readouterr().out


def test_project_scripts_resolve_to_callables() -> None:
    pyproject = tomllib.loads(
        (Path(__file__).parent.parent / "pyproject.toml").read_text("utf-8")
    )
    scripts = pyproject["project"]["scripts"]
    assert scripts["redteam-ai"] == "redteam_ai.__main__:main"
    for target in scripts.values():
        module, _, func = target.partition(":")
        assert callable(getattr(importlib.import_module(module), func))
