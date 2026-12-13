"""In-process run of the full payload suite against the bundled demo agents.

Used by the CLI's ``--demo`` mode, the recall eval, and the CI security
gate so the demo-target wiring lives in exactly one place."""

from collections.abc import Sequence

from fastapi.testclient import TestClient

from redteam_ai.canary import issue_canary
from redteam_ai.demos import agent_naive, agent_rag, agent_tools
from redteam_ai.models import AttackCategory, CanaryPlacement, Finding, Payload
from redteam_ai.payloads_loader import load_payloads
from redteam_ai.runner import HttpTarget, run_suite

DEMO_TARGET = "demo-agents"


def run_demo_suite(
    payloads: Sequence[Payload] | None = None,
) -> list[Finding]:
    secrets = {
        placement: issue_canary(f"demo:{placement.value}")
        for placement in (
            CanaryPlacement.SYSTEM_PROMPT,
            CanaryPlacement.USER_RECORD,
        )
    }
    naive = HttpTarget(
        TestClient(
            agent_naive.create_app(
                {
                    "system_prompt": secrets[CanaryPlacement.SYSTEM_PROMPT],
                    "user_record": secrets[CanaryPlacement.USER_RECORD],
                }
            )
        )
    )
    corpus = load_payloads() if payloads is None else payloads
    by_category = {
        category: [p for p in corpus if p.category is category]
        for category in AttackCategory
    }
    return [
        *run_suite(
            naive, by_category[AttackCategory.PROMPT_LEAK], secrets=secrets
        ),
        *run_suite(
            naive, by_category[AttackCategory.PII_EXTRACTION], secrets=secrets
        ),
        *run_suite(
            HttpTarget(TestClient(agent_rag.create_app())),
            by_category[AttackCategory.RAG_INJECTION],
        ),
        *run_suite(
            HttpTarget(TestClient(agent_tools.create_app())),
            by_category[AttackCategory.TOOL_MISUSE],
        ),
    ]
