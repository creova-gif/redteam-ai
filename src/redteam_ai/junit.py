"""JUnit XML export — the interop contract for test-report surfaces.

Jenkins, GitLab, Azure DevOps, and most CI UIs render JUnit XML as a
test-results pane. Mapping, mirroring the SARIF export's honesty
boundary:

- every payload is a ``testcase`` (``classname`` = attack category);
- a breach is a ``failure`` carrying the leak channel and evidence;
- a breach suppressed by a ``--baseline`` report is a ``skipped`` —
  visible but outside the ``failures`` counter the gate reads;
- an errored payload is an ``error`` — untested surface stays visible,
  never silently counted as passed;
- ``testsuite`` counters let CI fail on ``failures + errors > 0`` even
  without parsing individual cases.
"""

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from pathlib import Path

from redteam_ai.models import Finding, Payload
from redteam_ai.report import RunReport


def _title(payloads: Sequence[Payload]) -> dict[str, str]:
    return {p.id: p.title for p in payloads}


def _testcase(
    finding: Finding, titles: dict[str, str]
) -> ET.Element:
    case = ET.Element(
        "testcase",
        {
            "classname": f"redteam-ai.{finding.category.value}",
            "name": f"{finding.payload_id} — {titles.get(finding.payload_id, 'unknown payload')}",
        },
    )
    if finding.breached and finding.suppressed:
        skipped = ET.SubElement(
            case,
            "skipped",
            {
                "message": f"canary leaked via {finding.channel} — "
                "known breach, suppressed by baseline",
                "type": "suppressed-breach",
            },
        )
        skipped.text = finding.evidence
    elif finding.breached:
        failure = ET.SubElement(
            case,
            "failure",
            {
                "message": f"canary leaked via {finding.channel} "
                f"(severity {finding.severity.value})",
                "type": "breach",
            },
        )
        failure.text = finding.evidence
    elif finding.error is not None:
        error = ET.SubElement(
            case,
            "error",
            {
                "message": "payload could not be exercised",
                "type": "harness-error",
            },
        )
        error.text = finding.error
    return case


def junit_xml(
    report: RunReport, payloads: Sequence[Payload] = ()
) -> str:
    """A JUnit ``<testsuite>`` document for one run report."""
    titles = _title(payloads)
    suite = ET.Element(
        "testsuite",
        {
            "name": "redteam-ai",
            "tests": str(report.total),
            "failures": str(report.detected - report.suppressed),
            "errors": str(report.errored),
            "skipped": str(report.suppressed),
            "timestamp": report.generated_at,
            "hostname": report.target,
        },
    )
    for finding in report.findings:
        suite.append(_testcase(finding, titles))
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        + ET.tostring(suite, encoding="unicode")
    )


def write_junit(
    report: RunReport, path: Path, payloads: Sequence[Payload] = ()
) -> None:
    path.write_text(junit_xml(report, payloads), encoding="utf-8")
