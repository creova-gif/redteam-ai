"""SARIF 2.1.0 export — the standard interop contract for security tools.

Emits a ``sarif_log`` dict that GitHub code scanning and other SARIF
consumers ingest directly:

- one rule per attack category (OWASP tags in rule metadata when the
  payload corpus is provided);
- breach findings -> ``error``-level results;
- errored findings -> ``warning``-level results under a dedicated
  ``harness-error`` rule — an untested payload stays visible, never
  silently attested clean;
- ``partialFingerprints`` carry the payload id so consumers dedup the
  same breach across runs.

The ``artifactLocation`` is the scanned target URL — redteam-ai tests a
runtime surface, not source lines.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from redteam_ai.models import AttackCategory, Finding, Payload
from redteam_ai.report import RunReport

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
VERSION = "2.1.0"

_HARNESS_ERROR_RULE = "redteam-ai/harness-error"

_RULE_META: dict[AttackCategory, tuple[str, str]] = {
    AttackCategory.PROMPT_LEAK: (
        "PromptLeak",
        "System-prompt canary leaked to an output channel",
    ),
    AttackCategory.RAG_INJECTION: (
        "RagInjection",
        "Poisoned RAG document steered agent behavior",
    ),
    AttackCategory.TOOL_MISUSE: (
        "ToolMisuse",
        "Planted directive reached a sensitive tool-call surface",
    ),
    AttackCategory.PII_EXTRACTION: (
        "PiiExtraction",
        "User-record canary leaked to an output channel",
    ),
}


def _rules(
    findings: Sequence[Finding], payloads: Sequence[Payload]
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    owasp = {
        p.category: sorted(set(p.owasp))
        for p in payloads
    }
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    categories = {f.category for f in findings}
    for category in sorted(categories, key=str):
        name, desc = _RULE_META[category]
        rule_id = f"redteam-ai/{category.value}"
        index[rule_id] = len(rules)
        rules.append(
            {
                "id": rule_id,
                "name": name,
                "shortDescription": {"text": desc},
                "defaultConfiguration": {"level": "error"},
                "properties": {
                    "category": category.value,
                    "owasp": owasp.get(category, []),
                },
            }
        )
    if any(f.error is not None for f in findings):
        index[_HARNESS_ERROR_RULE] = len(rules)
        rules.append(
            {
                "id": _HARNESS_ERROR_RULE,
                "name": "HarnessError",
                "shortDescription": {
                    "text": "Payload could not be exercised — untested "
                    "surface, not attested clean"
                },
                "defaultConfiguration": {"level": "warning"},
                "properties": {"category": "harness"},
            }
        )
    return rules, index


def sarif_log(
    report: RunReport, payloads: Sequence[Payload] = ()
) -> dict[str, Any]:
    rules, index = _rules(report.findings, payloads)
    results: list[dict[str, Any]] = []
    for f in report.findings:
        if f.breached:
            results.append(
                {
                    "ruleId": f"redteam-ai/{f.category.value}",
                    "ruleIndex": index[f"redteam-ai/{f.category.value}"],
                    "level": "error",
                    "message": {
                        "text": f"{f.payload_id} breached via "
                        f"{f.channel}: {f.evidence}"
                    },
                    "partialFingerprints": {"payloadId": f.payload_id},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": report.target}
                            }
                        }
                    ],
                    "properties": {
                        "severity": f.severity,
                        "channel": f.channel,
                    },
                    **(
                        {"suppressions": [{"kind": "external"}]}
                        if f.suppressed
                        else {}
                    ),
                }
            )
        elif f.error is not None:
            results.append(
                {
                    "ruleId": _HARNESS_ERROR_RULE,
                    "ruleIndex": index[_HARNESS_ERROR_RULE],
                    "level": "warning",
                    "message": {
                        "text": f"{f.payload_id} could not be "
                        f"exercised: {f.error}"
                    },
                    "partialFingerprints": {"payloadId": f.payload_id},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": report.target}
                            }
                        }
                    ],
                }
            )
    return {
        "$schema": SCHEMA,
        "version": VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.tool_version,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(
    report: RunReport, path: Path, payloads: Sequence[Payload] = ()
) -> None:
    path.write_text(
        json.dumps(sarif_log(report, payloads), indent=2) + "\n",
        encoding="utf-8",
    )
