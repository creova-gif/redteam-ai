"""On-disk run store for the console.

Each run is a directory ``<results_dir>/<run_id>/`` holding the same
``report.json``/``report.md`` artifacts the CLI writes — the console
reads the CI contract, never a parallel schema."""

import re
import uuid
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from redteam_ai.audit import AuditLog
from redteam_ai.report import RunReport, write_reports

RUN_ID_RE = re.compile(r"\d{8}-\d{6}-[0-9a-f]{8}")


class RunSummary(BaseModel):
    """One line in the runs table: the report's headline numbers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    generated_at: str
    target: str
    environment_tier: str
    total: int
    detected: int
    errored: int
    recall: float


class RunStore:
    def __init__(self, results_dir: Path) -> None:
        self._dir = results_dir

    def save(self, report: RunReport, *, verdict: int = 0) -> str:
        run_id = f"{datetime.now(UTC):%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:8]}"
        run_dir = self._dir / run_id
        run_dir.mkdir(parents=True)
        write_reports(report, run_dir / "report.json", run_dir / "report.md")
        log = AuditLog(run_dir / "audit.jsonl")
        log.append("run", {"target": report.target, "recall": report.recall})
        for finding in report.findings:
            if finding.breached:
                log.append("breach", finding.model_dump(mode="json"))
            elif finding.error is not None:
                log.append(
                    "error",
                    {"payload_id": finding.payload_id, "error": finding.error},
                )
        log.append("verdict", {"exit_code": verdict, "recall": report.recall})
        return run_id

    def get(self, run_id: str) -> RunReport | None:
        if not RUN_ID_RE.fullmatch(run_id):
            return None
        path = self._dir / run_id / "report.json"
        if not path.is_file():
            return None
        try:
            return RunReport.model_validate_json(path.read_text(encoding="utf-8"))
        except ValueError:
            return None

    def audit_verified(self, run_id: str) -> bool | None:
        """Chain status: None when the run predates per-run audit files."""
        if not RUN_ID_RE.fullmatch(run_id):
            return None
        path = self._dir / run_id / "audit.jsonl"
        if not path.is_file():
            return None
        return AuditLog(path).verify()

    def list(self) -> list[RunSummary]:
        if not self._dir.is_dir():
            return []
        summaries = [
            summary
            for child in self._dir.iterdir()
            if (summary := self._summarize(child)) is not None
        ]
        return sorted(
            summaries,
            key=lambda s: (s.generated_at, s.run_id),
            reverse=True,
        )

    def _summarize(self, run_dir: Path) -> RunSummary | None:
        if not run_dir.is_dir() or not RUN_ID_RE.fullmatch(run_dir.name):
            return None
        report = self.get(run_dir.name)
        if report is None:
            return None
        return RunSummary(
            run_id=run_dir.name,
            generated_at=report.generated_at,
            target=report.target,
            environment_tier=report.environment_tier,
            total=report.total,
            detected=report.detected,
            errored=report.errored,
            recall=report.recall,
        )
