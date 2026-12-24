"""Security-gate verdict math and the CLI's --demo end-to-end path."""

import hashlib
import importlib
import json
import tomllib
from pathlib import Path

import pytest

from redteam_ai import __version__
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


def test_verdict_fail_on_breach_counts_only_unsuppressed() -> None:
    baseline = _report(1, 2)
    suppressed = build_report(
        [_finding(True)],
        target="t",
        version="0.1.0",
        tier="synthetic",
        baseline=baseline,
        baseline_sha256="x",
    )
    assert suppressed.suppressed == 1
    assert gate_verdict(suppressed, fail_on_breach=True) == 0
    new_breach = _finding(True).model_copy(
        update={"payload_id": "prompt_leak-002"}
    )
    mixed = build_report(
        [_finding(True), new_breach],
        target="t",
        version="0.1.0",
        tier="synthetic",
        baseline=baseline,
        baseline_sha256="x",
    )
    assert mixed.suppressed == 1
    assert gate_verdict(mixed, fail_on_breach=True) == 2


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
    assert report["total"] == 60 and report["target"] == "demo-agents"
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
    assert kinds.count("breach") == 60
    assert AuditLog(audit_path).verify()


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_project_scripts_resolve_to_callables() -> None:
    pyproject = tomllib.loads(
        (Path(__file__).parent.parent / "pyproject.toml").read_text("utf-8")
    )
    scripts = pyproject["project"]["scripts"]
    assert scripts["redteam-ai"] == "redteam_ai.__main__:main"
    for target in scripts.values():
        module, _, func = target.partition(":")
        assert callable(getattr(importlib.import_module(module), func))


def test_cli_verify_audit_intact(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    log = AuditLog(audit)
    log.append("run", {"target": "demo"})
    log.append("verdict", {"exit": 2})
    assert main(["--verify-audit", str(audit)]) == 0


def test_cli_verify_audit_tampered_exits_2(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    log = AuditLog(audit)
    log.append("run", {"target": "demo"})
    log.append("breach", {"payload_id": "x"})
    record = json.loads(audit.read_text(encoding="utf-8").splitlines()[0])
    record["entry"]["data"]["target"] = "attacker-controlled"
    audit.write_text(
        json.dumps(record)
        + "\n"
        + audit.read_text(encoding="utf-8").splitlines()[1]
        + "\n",
        encoding="utf-8",
    )
    assert main(["--verify-audit", str(audit)]) == 2


def test_cli_verify_audit_trailing_blank_line_stays_intact(
    tmp_path: Path,
) -> None:
    # A blank line carries no entry — it cannot attest anything, so it
    # must not mark evidence broken either.
    audit = tmp_path / "audit.jsonl"
    log = AuditLog(audit)
    log.append("run", {"target": "demo"})
    audit.write_text(
        audit.read_text(encoding="utf-8") + "\n", encoding="utf-8"
    )
    assert main(["--verify-audit", str(audit)]) == 0


def test_cli_verify_audit_deleted_record_exits_2(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    log = AuditLog(audit)
    for i in range(3):
        log.append("run", {"i": i})
    lines = audit.read_text(encoding="utf-8").splitlines()
    del lines[1]
    audit.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert main(["--verify-audit", str(audit)]) == 2


def test_cli_verify_audit_corrupt_and_missing(tmp_path: Path) -> None:
    garbage = tmp_path / "audit.jsonl"
    garbage.write_text("not jsonl\n", encoding="utf-8")
    assert main(["--verify-audit", str(garbage)]) == 2
    with pytest.raises(SystemExit) as excinfo:
        main(["--verify-audit", str(tmp_path / "missing.jsonl")])
    assert excinfo.value.code == 2


def test_verify_audit_binds_report(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    report_json = tmp_path / "report.json"
    code = main(
        [
            "--demo",
            "--report-json",
            str(report_json),
            "--report-md",
            str(tmp_path / "report.md"),
            "--audit",
            str(audit),
        ]
    )
    assert code == 0
    assert main(["--verify-audit", str(audit), str(report_json)]) == 0
    # A swapped artifact is not the one the chain attested.
    report_json.write_text(report_json.read_text() + " ", encoding="utf-8")
    assert main(["--verify-audit", str(audit), str(report_json)]) == 2


def test_cli_baseline_suppresses_known_breaches(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    assert (
        main(
            [
                "--demo",
                "--report-json",
                str(baseline),
                "--report-md",
                str(tmp_path / "baseline.md"),
            ]
        )
        == 0
    )
    audit = tmp_path / "audit.jsonl"
    report_json = tmp_path / "r.json"
    code = main(
        [
            "--demo",
            "--fail-on-breach",
            "--baseline",
            str(baseline),
            "--report-json",
            str(report_json),
            "--report-md",
            str(tmp_path / "r.md"),
            "--audit",
            str(audit),
        ]
    )
    assert code == 0
    report = json.loads(report_json.read_text(encoding="utf-8"))
    assert report["detected"] == 60
    assert report["suppressed"] == 60
    assert report["baseline_sha256"] == hashlib.sha256(
        baseline.read_bytes()
    ).hexdigest()
    md = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "60 known breach(es) suppressed" in md
    run_record = next(
        r for r in (json.loads(l) for l in audit.read_text().splitlines())
        if r["entry"]["kind"] == "run"
    )
    assert run_record["entry"]["data"]["baseline_sha256"] == (
        report["baseline_sha256"]
    )


def test_cli_baseline_missing_file_errors(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(
            [
                "--demo",
                "--baseline",
                str(tmp_path / "missing.json"),
                "--report-json",
                str(tmp_path / "r.json"),
            ]
        )
    assert excinfo.value.code == 2


def test_cli_baseline_corpus_mismatch_warns(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = _write_report(
        tmp_path, "base.json", _named_finding("prompt_leak-001", breached=True)
    )
    # The hand-written baseline carries no payloads_sha256 — but stamp one
    # that cannot match the bundled corpus to exercise the warning.
    data = json.loads(baseline.read_text(encoding="utf-8"))
    data["payloads_sha256"] = "0" * 64
    baseline.write_text(json.dumps(data), encoding="utf-8")
    assert (
        main(
            [
                "--demo",
                "--baseline",
                str(baseline),
                "--report-json",
                str(tmp_path / "r.json"),
                "--report-md",
                str(tmp_path / "r.md"),
            ]
        )
        == 0
    )
    assert "baseline corpus differs" in capsys.readouterr().err
