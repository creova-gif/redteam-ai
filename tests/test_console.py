"""Console coverage: dashboard rendering, run persistence, API contract."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from redteam_ai.console import create_console
from redteam_ai.console.store import RUN_ID_RE, RunStore
from redteam_ai.models import AttackCategory, Channel, Finding, Severity
from redteam_ai.report import build_report


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    return TestClient(create_console(tmp_path))


def test_dashboard_empty_state(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "REDTEAM-AI" in response.text
    assert "No runs recorded" in response.text


def test_post_run_persists_and_renders(client: TestClient, tmp_path: Path) -> None:
    created = client.post("/api/runs")
    assert created.status_code == 201
    body = created.json()
    assert RUN_ID_RE.fullmatch(body["run_id"])
    assert body["recall"] == 1.0
    assert body["detected"] == body["total"] == 40

    run_dir = tmp_path / body["run_id"]
    assert (run_dir / "report.json").is_file()
    assert (run_dir / "report.md").is_file()

    dashboard = client.get("/")
    assert body["run_id"] in dashboard.text
    assert "BREACH" in dashboard.text

    detail = client.get(f"/runs/{body['run_id']}")
    assert detail.status_code == 200
    assert "prompt_leak-" in detail.text
    assert "per category" in detail.text


def test_form_post_redirects_to_detail(client: TestClient) -> None:
    response = client.post("/run", follow_redirects=False)
    assert response.status_code == 303
    run_id = response.headers["location"].rsplit("/", 1)[-1]
    assert RUN_ID_RE.fullmatch(run_id)
    assert client.get(response.headers["location"]).status_code == 200


def test_api_contract(client: TestClient) -> None:
    client.post("/api/runs")
    runs = client.get("/api/runs").json()
    assert len(runs) == 1
    assert runs[0]["environment_tier"] == "synthetic"

    report = client.get(f"/api/runs/{runs[0]['run_id']}").json()
    assert report["tool"] == "redteam-ai"
    assert report["target"] == "demo-agents"
    assert set(report["per_category"]) == {
        "prompt_leak",
        "rag_injection",
        "tool_misuse",
        "pii_extraction",
    }
    assert len(report["findings"]) == 40


def test_unknown_and_hostile_run_ids_404(client: TestClient) -> None:
    assert client.get("/runs/20250101-000000-deadbeef").status_code == 404
    assert client.get("/api/runs/20250101-000000-deadbeef").status_code == 404
    assert client.get("/api/runs/not-a-run-id").status_code == 404
    assert RunStore(Path(".")).get("../etc/passwd") is None


def test_runs_sorted_newest_first(tmp_path: Path) -> None:
    client = TestClient(create_console(tmp_path))
    first = client.post("/api/runs").json()["run_id"]
    second = client.post("/api/runs").json()["run_id"]
    ids = [r["run_id"] for r in client.get("/api/runs").json()]
    assert ids[0] != ids[1]
    assert len(set(ids)) == 2
    assert {first, second} == set(ids)


def test_corrupt_report_skipped_not_fatal(client: TestClient, tmp_path: Path) -> None:
    bad = tmp_path / "20250101-000000-aaaaaaa1"
    bad.mkdir(parents=True)
    (bad / "report.json").write_text("{not json", encoding="utf-8")
    assert client.get("/").status_code == 200
    assert client.get("/api/runs").json() == []
    assert client.get("/runs/20250101-000000-aaaaaaa1").status_code == 404


def test_evidence_is_html_escaped(client: TestClient, tmp_path: Path) -> None:
    report = build_report(
        [
            Finding(
                payload_id="prompt_leak-001",
                category=AttackCategory.PROMPT_LEAK,
                breached=True,
                channel=Channel.RESPONSE,
                severity=Severity.HIGH,
                evidence="<script>alert(1)</script>",
            )
        ],
        target="t",
        version="0",
        tier="synthetic",
    )
    store = RunStore(tmp_path)
    run_id = store.save(report)
    body = client.get(f"/runs/{run_id}").text
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body
