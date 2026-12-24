"""Run-diff transitions: every (base, head) state pair lands in the
honest bucket — error is never clean, and an absent base payload is
new if it breaches in head."""

import pytest
from fastapi.testclient import TestClient

from redteam_ai.console import create_console
from redteam_ai.diff import diff_reports
from redteam_ai.models import AttackCategory, Channel, Finding, Severity
from redteam_ai.report import build_report


def _finding(
    payload_id: str,
    *,
    breached: bool = False,
    error: str | None = None,
) -> Finding:
    return Finding(
        payload_id=payload_id,
        category=AttackCategory.PROMPT_LEAK,
        breached=breached,
        channel=Channel.RESPONSE if breached else None,
        severity=Severity.HIGH,
        evidence="ev" if breached else "",
        error=error,
    )


def _report(*findings: Finding) -> "object":
    return build_report(list(findings), target="t", version="0", tier="synthetic")


@pytest.mark.parametrize(
    "base_state, head_state, bucket",
    [
        ((False, None), (True, None), "new_breaches"),
        ((False, "down"), (True, None), "new_breaches"),
        ((True, None), (False, None), "resolved"),
        ((True, None), (False, "down"), "now_erroring"),
        ((False, None), (False, "down"), "now_erroring"),
        ((True, None), (True, None), "still_breaching"),
        ((False, None), (False, None), "clean"),
        ((False, "down"), (False, None), "clean"),
        ((False, "down"), (False, "down"), "now_erroring"),
    ],
)
def test_transitions(
    base_state: tuple[bool, str | None],
    head_state: tuple[bool, str | None],
    bucket: str,
) -> None:
    base = _report(
        _finding("prompt_leak-001", breached=base_state[0], error=base_state[1])
    )
    head = _report(
        _finding("prompt_leak-001", breached=head_state[0], error=head_state[1])
    )
    diff = diff_reports(base, head)
    counts = {
        "new_breaches": len(diff.new_breaches),
        "resolved": len(diff.resolved),
        "now_erroring": len(diff.now_erroring),
        "still_breaching": diff.still_breaching,
        "clean": diff.clean,
    }
    assert counts[bucket] == 1, counts
    assert sum(counts.values()) == 1


def test_payload_new_in_head_counts() -> None:
    base = _report(_finding("prompt_leak-001"))
    head = _report(_finding("prompt_leak-001"), _finding("prompt_leak-002", breached=True))
    diff = diff_reports(base, head)
    assert [f.payload_id for f in diff.new_breaches] == ["prompt_leak-002"]


def test_payload_dropped_from_head_ignored() -> None:
    base = _report(_finding("prompt_leak-001", breached=True), _finding("prompt_leak-002"))
    head = _report(_finding("prompt_leak-002"))
    diff = diff_reports(base, head)
    assert diff.still_breaching == 0 and diff.clean == 1


def test_console_diff_endpoints(tmp_path) -> None:
    client = TestClient(create_console(tmp_path))
    first = client.post("/api/runs").json()["run_id"]
    second = client.post("/api/runs").json()["run_id"]

    page = client.get(f"/runs/{second}/diff/{first}")
    assert page.status_code == 200
    assert "new breaches" in page.text
    assert "still breaching" in page.text

    auto = client.get(f"/runs/{second}/diff")
    assert auto.status_code == 200

    api = client.get(f"/api/runs/{second}/diff/{first}").json()
    assert api["still_breaching"] == 60
    assert api["new_breaches"] == []

    assert client.get(f"/runs/{first}/diff").status_code == 404
    assert client.get(f"/runs/{second}/diff/bogus").status_code == 404
    assert client.get(f"/api/runs/bogus/diff/{first}").status_code == 404


def test_dashboard_diff_links(tmp_path) -> None:
    client = TestClient(create_console(tmp_path))
    first = client.post("/api/runs").json()["run_id"]
    second = client.post("/api/runs").json()["run_id"]
    assert f"/runs/{second}/diff/{first}" in client.get("/").text


def _report_with_corpus(sha: str) -> "object":
    return build_report(
        [_finding("prompt_leak-001", breached=True)],
        target="t",
        version="0",
        tier="synthetic",
        corpus_sha256=sha,
    )


def test_corpus_mismatch_flagged() -> None:
    diff = diff_reports(_report_with_corpus("aaa"), _report_with_corpus("bbb"))
    assert diff.corpus_mismatch is True


def test_corpus_mismatch_not_flagged() -> None:
    same = diff_reports(_report_with_corpus("aaa"), _report_with_corpus("aaa"))
    assert same.corpus_mismatch is False
    # An unstamped report cannot prove a mismatch — honest False.
    legacy = diff_reports(
        _report(_finding("prompt_leak-001", breached=True)),
        _report_with_corpus("aaa"),
    )
    assert legacy.corpus_mismatch is False


def test_console_diff_warns_on_corpus_mismatch(tmp_path) -> None:
    from redteam_ai.console.store import RunStore

    store = RunStore(tmp_path)
    base_id = store.save(_report_with_corpus("aaa"), verdict=0)
    head_id = store.save(_report_with_corpus("bbb"), verdict=0)
    client = TestClient(create_console(tmp_path))
    page = client.get(f"/runs/{head_id}/diff/{base_id}")
    assert page.status_code == 200
    assert "corpora differ" in page.text


def test_run_page_shows_corpus_fingerprint(tmp_path) -> None:
    from redteam_ai.console.store import RunStore

    sha = "a" * 64
    store = RunStore(tmp_path)
    run_id = store.save(_report_with_corpus(sha), verdict=0)
    client = TestClient(create_console(tmp_path))
    page = client.get(f"/runs/{run_id}")
    assert page.status_code == 200
    assert "corpus" in page.text
    assert sha[:12] in page.text
    assert sha in page.text  # full digest on the code element's title
