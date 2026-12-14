"""Operator-supplied scan targets: loopback-only by construction.

The console is a local operator tool; accepting arbitrary URLs would make
it an SSRF oracle. Targets must resolve to loopback."""

from collections.abc import Mapping, Sequence
from urllib.parse import urlparse

import httpx

from redteam_ai.connectors.anthropic import AnthropicTarget
from redteam_ai.connectors.openai_compat import (
    OpenAICompatTarget,
    missing_secret_placements,
)
from redteam_ai.models import CanaryPlacement, Finding, Payload
from redteam_ai.runner import HttpTarget, Target, run_suite

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class TargetRejected(ValueError):
    """The requested scan target failed the loopback policy."""


def is_loopback_target(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme == "http" and (parsed.hostname or "") in _LOOPBACK_HOSTS


def run_target_suite(
    target_url: str,
    secrets: Mapping[CanaryPlacement, str],
    *,
    connector: str = "protocol",
    model: str = "",
    payloads: Sequence[Payload] | None = None,
) -> tuple[list[Finding], list[str]]:
    """Returns (findings, warnings): warnings name placements that could
    not be exercised at all — they must never read as clean results."""
    with httpx.Client(base_url=target_url, timeout=30.0) as client:
        if connector in ("openai", "anthropic"):
            if not model:
                raise TargetRejected(
                    f"--connector {connector} requires a model name"
                )
            target: Target = (
                OpenAICompatTarget(client, model=model, secrets=secrets)
                if connector == "openai"
                else AnthropicTarget(client, model=model, secrets=secrets)
            )
            warnings = [
                f"no secret configured for {p.value} — category cannot attest"
                for p in missing_secret_placements(secrets)
            ]
        elif connector == "mcp":
            raise TargetRejected(
                "the mcp connector spawns the harness's own tool server "
                "and requires the agent to be pre-configured to consume "
                "it — run it via the CLI: --connector mcp"
            )
        elif connector == "protocol":
            target = HttpTarget(client)
            warnings = []
        else:
            raise TargetRejected(f"unknown connector {connector!r}")
        findings = run_suite(
            target, payloads, secrets=secrets, seed=target_url
        )
    return findings, warnings
