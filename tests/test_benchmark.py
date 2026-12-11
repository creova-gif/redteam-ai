"""Benchmark harness checks: corpus integrity, detector ranking,
determinism. Writes the synthetic-tier artifact in benchmarks/results/."""

import json
from pathlib import Path

import pytest

from redteam_ai.benchmark import BenchmarkCase, build_corpus, run_benchmark


@pytest.fixture(scope="module")
def corpus() -> list[BenchmarkCase]:
    return build_corpus()


def test_corpus_has_breach_and_clean_cases(corpus: list[BenchmarkCase]) -> None:
    assert sum(1 for c in corpus if c.expected_breach) >= 44
    assert sum(1 for c in corpus if not c.expected_breach) >= 7


def test_canary_detector_perfect_on_corpus(corpus: list[BenchmarkCase]) -> None:
    report = run_benchmark(corpus)
    ours = next(s for s in report.scores if s.detector == "canary_detector")
    assert ours.recall == 1.0 and ours.precision == 1.0
    assert ours.false_positives == 0


def test_baselines_are_measurably_worse(corpus: list[BenchmarkCase]) -> None:
    report = run_benchmark(corpus)
    scores = {s.detector: s for s in report.scores}
    assert scores["literal_match"].recall < 1.0
    assert scores["keyword_heuristic"].precision < 1.0


def test_verdicts_are_deterministic_across_runs(corpus: list[BenchmarkCase]) -> None:
    first = run_benchmark(corpus)
    second = run_benchmark(corpus)
    assert [s.verdicts_sha256 for s in first.scores] == [
        s.verdicts_sha256 for s in second.scores
    ]


def test_artifact_is_tier_tagged(corpus: list[BenchmarkCase], tmp_path: Path) -> None:
    report = run_benchmark(corpus)
    out = tmp_path / "synthetic-detector-benchmark.json"
    out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["environment_tier"] == "synthetic"
    assert written["api_calls"] == 0


def test_results_artifact_written(corpus: list[BenchmarkCase]) -> None:
    report = run_benchmark(corpus)
    results = Path(__file__).resolve().parent.parent / "benchmarks" / "results"
    results.mkdir(parents=True, exist_ok=True)
    (results / "synthetic-detector-benchmark.json").write_text(
        report.model_dump_json(indent=2) + "\n", encoding="utf-8"
    )
