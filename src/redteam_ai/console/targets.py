"""Operator-supplied scan targets: loopback-only by construction.

The console is a local operator tool; accepting arbitrary URLs would make
it an SSRF oracle. Targets must resolve to loopback."""

from collections.abc import Mapping
from urllib.parse import urlparse

import httpx

from redteam_ai.models import CanaryPlacement, Finding
from redteam_ai.runner import HttpTarget, run_suite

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
    target_url: str, secrets: Mapping[CanaryPlacement, str]
) -> list[Finding]:
    with httpx.Client(base_url=target_url, timeout=30.0) as client:
        return run_suite(HttpTarget(client), secrets=secrets, seed=target_url)
