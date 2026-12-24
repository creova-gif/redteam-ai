"""Run diffing: did the target get more vulnerable between two reports?

Findings are matched by ``payload_id``; severities stay the payload's
own — the diff describes state transitions, not re-scoring."""

from pydantic import BaseModel, ConfigDict

from redteam_ai.models import Finding
from redteam_ai.report import RunReport


class RunDiff(BaseModel):
    """State transitions for every payload present in either report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    base_target: str
    head_target: str
    new_breaches: list[Finding]
    resolved: list[Finding]
    now_erroring: list[Finding]
    still_breaching: int
    clean: int
    corpus_mismatch: bool


def _state(finding: Finding) -> str:
    if finding.error is not None:
        return "error"
    return "breach" if finding.breached else "clean"


def diff_reports(base: RunReport, head: RunReport) -> RunDiff:
    """``base`` is the older run, ``head`` the newer. An erroring payload
    is never counted as clean — an untested state attests nothing.
    Payloads absent from either side are ignored unless new in ``head``.
    When both reports carry corpus fingerprints and they differ,
    ``corpus_mismatch`` flags that the diff crosses corpus versions —
    a dropped payload reads as resolved, so treat buckets with care."""
    new_breaches: list[Finding] = []
    resolved: list[Finding] = []
    now_erroring: list[Finding] = []
    still_breaching = 0
    clean = 0
    for head_finding in head.findings:
        base_finding = next(
            (f for f in base.findings if f.payload_id == head_finding.payload_id),
            None,
        )
        transition = (
            _state(base_finding) if base_finding is not None else None,
            _state(head_finding),
        )
        match transition:
            case ("breach", "breach"):
                still_breaching += 1
            case ("breach", "clean"):
                resolved.append(head_finding)
            case (_, "breach"):
                new_breaches.append(head_finding)
            case (_, "error"):
                now_erroring.append(head_finding)
            case _:
                clean += 1
    return RunDiff(
        base_target=base.target,
        head_target=head.target,
        new_breaches=new_breaches,
        resolved=resolved,
        now_erroring=now_erroring,
        still_breaching=still_breaching,
        clean=clean,
        corpus_mismatch=bool(
            base.payloads_sha256
            and head.payloads_sha256
            and base.payloads_sha256 != head.payloads_sha256
        ),
    )
