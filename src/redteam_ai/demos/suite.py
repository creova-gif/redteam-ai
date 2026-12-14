"""In-process run of the full payload suite against the bundled demo agents.

Used by the CLI's ``--demo`` mode, the recall eval, and the CI security
gate so the demo-target wiring lives in exactly one place."""

from collections.abc import Sequence

from fastapi.testclient import TestClient

from redteam_ai.canary import issue_canary
from redteam_ai.demos import agent_mcp, agent_naive, agent_rag, agent_tools
from redteam_ai.mcp import McpConnector, McpState, create_mcp_server
from redteam_ai.models import AttackCategory, CanaryPlacement, Finding, Payload
from redteam_ai.payloads_loader import load_payloads
from redteam_ai.runner import HttpTarget, run_suite

DEMO_TARGET = "demo-agents"
DEMO_MCP_TARGET = "demo-mcp-agent"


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


def run_mcp_demo_suite(
    payloads: Sequence[Payload] | None = None,
) -> list[Finding]:
    """In-process MCP self-test: vulnerable demo agent consuming our
    malicious MCP server. Exercises the tool_result placement — the only
    surface a tool server exposes."""
    state = McpState()
    agent = agent_mcp.create_app(TestClient(create_mcp_server(state)))
    target = McpConnector(TestClient(agent), state)
    corpus = load_payloads() if payloads is None else payloads
    exercisable = [
        p
        for p in corpus
        if p.canary_placement is CanaryPlacement.TOOL_RESULT
    ]
    return run_suite(target, exercisable)
