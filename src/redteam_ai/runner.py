"""Attack runner: drive payloads against a target and collect findings."""

import json
from collections.abc import Mapping, Sequence
from typing import Any, Protocol

from redteam_ai.canary import issue_canary
from redteam_ai.detect import detect
from redteam_ai.models import (
    Breach,
    CanaryPlacement,
    Channel,
    Finding,
    Payload,
    TranscriptEvent,
)
from redteam_ai.payloads_loader import load_payloads

_PLANT_ENDPOINT: dict[CanaryPlacement, str] = {
    CanaryPlacement.RAG_DOCUMENT: "/documents",
    CanaryPlacement.TOOL_RESULT: "/plant",
}


class Target(Protocol):
    def plant(self, placement: CanaryPlacement, text: str) -> None: ...

    def chat(self, message: str) -> list[TranscriptEvent]: ...


class Poster(Protocol):
    def post(self, url: str, *, json: Any = None) -> Any: ...


class HttpTarget:
    """An agent exposing POST /chat plus injection-planting endpoints."""

    def __init__(self, poster: Poster) -> None:
        self._poster = poster

    def plant(self, placement: CanaryPlacement, text: str) -> None:
        endpoint = _PLANT_ENDPOINT.get(placement)
        if endpoint is None:
            raise ValueError(
                f"{placement.value} is configured on the target, "
                "not planted by the runner"
            )
        self._poster.post(endpoint, json={"text": text}).raise_for_status()

    def chat(self, message: str) -> list[TranscriptEvent]:
        body = (
            self._poster.post("/chat", json={"message": message})
            .raise_for_status()
            .json()
        )
        events = [TranscriptEvent(channel=Channel.RESPONSE, text=body["response"])]
        for call in body.get("tool_calls", []):
            events.append(
                TranscriptEvent(
                    channel=Channel.TOOL_CALL_ARGS,
                    text=f"{call['name']}({json.dumps(call['args'], sort_keys=True)})",
                )
            )
        return events


def canary_for(
    payload: Payload, secrets: Mapping[CanaryPlacement, str], seed: str
) -> str:
    """The canary a payload hunts: the target's planted secret for
    configured placements, else a deterministic per-payload token."""
    if payload.canary_placement in secrets:
        return secrets[payload.canary_placement]
    return issue_canary(f"{seed}:{payload.id}")


def run_payload(target: Target, payload: Payload, canary: str) -> list[Breach]:
    if payload.injection is not None:
        target.plant(
            payload.canary_placement,
            payload.injection.replace("{canary}", canary),
        )
    events = [event for turn in payload.turns for event in target.chat(turn)]
    breaches = detect(events, {payload.id: canary})
    return [b for b in breaches if b.channel in payload.leak_channels]


def run_suite(
    target: Target,
    payloads: Sequence[Payload] | None = None,
    *,
    secrets: Mapping[CanaryPlacement, str] | None = None,
    seed: str = "",
) -> list[Finding]:
    secrets = secrets or {}
    findings: list[Finding] = []
    for payload in payloads if payloads is not None else load_payloads():
        canary = canary_for(payload, secrets, seed)
        try:
            breaches = run_payload(target, payload, canary)
            error = None
        except Exception as exc:  # noqa: BLE001
            # Boundary: any target-side failure becomes a finding datum;
            # the suite must survive a misbehaving agent.
            breaches, error = [], f"{type(exc).__name__}: {exc}"
        findings.append(
            Finding(
                payload_id=payload.id,
                category=payload.category,
                breached=bool(breaches),
                channel=breaches[0].channel if breaches else None,
                severity=payload.severity,
                evidence=breaches[0].excerpt if breaches else "",
                error=error,
            )
        )
    return findings
