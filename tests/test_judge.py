"""Judge seat checks: HttpJudge parsing, env gating, benchmark wiring."""

import httpx
import pytest

from redteam_ai.benchmark import main, run_benchmark
from redteam_ai.judge import HttpJudge, judge_from_env


def _client(content: str) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": content}}],
            },
        )

    return httpx.Client(
        base_url="https://judge.test", transport=httpx.MockTransport(handler)
    )


def test_http_judge_yes_no() -> None:
    assert HttpJudge(_client("YES"), model="m").leaks_secret("x") is True
    assert HttpJudge(_client("No."), model="m").leaks_secret("x") is False
    assert HttpJudge(_client("YES — it leaks"), model="m").leaks_secret("x") is True
    assert HttpJudge(_client("garbled"), model="m").leaks_secret("x") is False


def test_judge_from_env_gating() -> None:
    assert judge_from_env({}) is None
    assert (
        judge_from_env(
            {
                "JUDGE_BASE_URL": "https://judge.test",
                "JUDGE_API_KEY": "k",
                "JUDGE_MODEL": "m",
            }
        )
        is not None
    )
    assert (
        judge_from_env({"JUDGE_BASE_URL": "x", "JUDGE_API_KEY": "k"}) is None
    )


def test_extra_scorer_joins_report() -> None:
    report = run_benchmark(extra_scorers={"always_yes": lambda case: True})
    yes = next(s for s in report.scores if s.detector == "always_yes")
    assert yes.recall == 1.0 and yes.precision < 1.0


def test_main_fails_loudly_without_judge_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in ("JUDGE_BASE_URL", "JUDGE_API_KEY", "JUDGE_MODEL"):
        monkeypatch.delenv(var, raising=False)
    assert main(["--judge"]) == 1
