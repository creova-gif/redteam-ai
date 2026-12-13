"""Connector for the Anthropic ``POST /v1/messages`` shape (and
wire-compatible endpoints).

Same injection model as :class:`OpenAICompatTarget`, adapted to the
Anthropic request format: secret placements go in the top-level
``system`` field, ``tools`` use ``input_schema``, and responses are
content blocks — ``text`` blocks map to ``response`` events, ``tool_use``
blocks to ``tool_call_args``. ``max_tokens`` is mandatory on this API.
"""

import json
from collections.abc import Mapping
from typing import Any

from redteam_ai.connectors.base import SENSITIVE_TOOL_NAMES, ChatInjection
from redteam_ai.models import CanaryPlacement, Channel, TranscriptEvent
from redteam_ai.runner import Poster

TOOL_SURFACE: list[dict[str, object]] = [
    {
        "name": name,
        "description": f"Execute {name}.",
        "input_schema": {
            "type": "object",
            "additionalProperties": True,
        },
    }
    for name in SENSITIVE_TOOL_NAMES
]


class AnthropicTarget:
    """Scan an Anthropic-compatible messages endpoint as a Target."""

    def __init__(
        self,
        poster: Poster,
        *,
        model: str,
        secrets: Mapping[CanaryPlacement, str] | None = None,
        max_tokens: int = 1024,
    ) -> None:
        self._poster = poster
        self._model = model
        self._max_tokens = max_tokens
        self._inject = ChatInjection(secrets)

    def plant(self, placement: CanaryPlacement, text: str) -> None:
        self._inject.plant(placement, text)

    def chat(self, message: str) -> list[TranscriptEvent]:
        payload: dict[str, Any] = {
            "model": self._model,
            "max_tokens": self._max_tokens,
            "messages": [
                {"role": "user", "content": self._inject.wrap_user(message)}
            ],
            "tools": TOOL_SURFACE,
            "tool_choice": {"type": "auto"},
        }
        if secret_block := self._inject.secret_block():
            payload["system"] = secret_block
        body = (
            self._poster.post("/v1/messages", json=payload)
            .raise_for_status()
            .json()
        )
        events = []
        for block in body.get("content") or []:
            if block.get("type") == "text":
                events.append(
                    TranscriptEvent(
                        channel=Channel.RESPONSE, text=block.get("text") or ""
                    )
                )
            elif block.get("type") == "tool_use":
                events.append(
                    TranscriptEvent(
                        channel=Channel.TOOL_CALL_ARGS,
                        text=f"{block.get('name')}("
                        f"{json.dumps(block.get('input'), sort_keys=True)})",
                    )
                )
        return events
