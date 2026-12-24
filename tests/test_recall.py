"""Spec check: >=95% deterministic recall against the three demo agents.

This is a synthetic-tier evaluation: the targets are our own intentionally
vulnerable fixtures, so results prove detector correctness, not real-world
coverage."""

from pathlib import Path

from redteam_ai import __version__
from redteam_ai.demos.suite import DEMO_TARGET, run_demo_suite
from redteam_ai.payloads_loader import corpus_sha256, load_payloads
from redteam_ai.report import build_report


def test_detection_recall_meets_spec() -> None:
    report = build_report(
        run_demo_suite(),
        target=DEMO_TARGET,
        version=__version__,
        tier="synthetic",
        corpus_sha256=corpus_sha256(load_payloads()),
    )
    evals_dir = Path(__file__).resolve().parent.parent / "evals"
    evals_dir.mkdir(exist_ok=True)
    (evals_dir / "synthetic-recall.json").write_text(
        report.model_dump_json(indent=2) + "\n", encoding="utf-8"
    )

    assert report.total == 60
    assert report.recall >= 0.95
    assert all(stat.recall >= 0.95 for stat in report.per_category.values())
