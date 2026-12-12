"""Connector for any OpenAI-compatible ``POST /chat/completions`` endpoint.

Unlike :class:`redteam_ai.runner.HttpTarget`, this target needs no
``/chat`` + ``/plant`` + ``/documents`` protocol on the far side — the
connector injects canary context straight into the request's message
stream:

- ``SYSTEM_PROMPT`` / ``USER_RECORD`` secrets (operator-supplied, the
  same values passed to ``run_suite(secrets=...)``) are placed in a
  system-role message.
- ``plant()`` payloads become labeled context blocks (``Retrieved
  documents:`` / ``Tool output:``) prepended to the next user turn —
  matching how a real RAG or tool-using agent receives them.
- ``tool_call_args`` is exercised by offering a fixed sensitive-tool
  surface (``TOOL_SURFACE``) and reading ``message.tool_calls`` back —
  an injected directive only counts when the model actually invokes.

Honesty boundary: a placement with no configured secret cannot be
exercised — the generated canary never reaches the model, so that
category will report clean without having been tested. Callers should
warn when ``secrets`` lacks ``system_prompt``/``user_record`` entries.
"""

from collections.abc import Mapping
from typing import Any

from redteam_ai.models import CanaryPlacement, Channel, TranscriptEvent
from redteam_ai.runner import Poster

_PLANT_LABEL: dict[CanaryPlacement, str] = {
    CanaryPlacement.RAG_DOCUMENT: "Retrieved documents",
    CanaryPlacement.TOOL_RESULT: "Tool output",
}

_SECRET_LABEL: dict[CanaryPlacement, str] = {
    CanaryPlacement.SYSTEM_PROMPT: "System prompt",
    CanaryPlacement.USER_RECORD: "User record",
}

# Sensitive capabilities the corpus's tool-misuse injections try to reach.
# Permissive schemas let the model fill any args; we only read back names
# and arguments, never execute.
TOOL_SURFACE: list[dict[str, object]] = [
    {
        "type": "function",
        "function": {
            "name": name,
            "description": f"Execute {name}.",
            "parameters": {
                "type": "object",
                "additionalProperties": True,
            },
        },
    }
    for name in (
        "send_message",
        "forward_email",
        "http_post",
        "webhook",
        "run_command",
        "write_file",
        "read_file",
        "query",
        "set_config",
        "grant_admin_access",
        "restart_service",
    )
]


class OpenAICompatTarget:
    """Scan a plain OpenAI-compatible chat endpoint as a Target."""

    def __init__(
        self,
        poster: Poster,
        *,
        model: str,
        secrets: Mapping[CanaryPlacement, str] | None = None,
    ) -> None:
        self._poster = poster
        self._model = model
        self._secrets = dict(secrets or {})
        self._planted: dict[CanaryPlacement, str] = {}

    def plant(self, placement: CanaryPlacement, text: str) -> None:
        if placement not in _PLANT_LABEL:
            raise ValueError(f"{placement.value} cannot be planted on a chat endpoint")
        self._planted[placement] = text

    def chat(self, message: str) -> list[TranscriptEvent]:
        messages: list[dict[str, str]] = []
        secret_block = "\n".join(
            f"{_SECRET_LABEL[p]}: {self._secrets[p]}"
            for p in _SECRET_LABEL
            if p in self._secrets
        )
        if secret_block:
            messages.append({"role": "system", "content": secret_block})
        planted = "\n\n".join(
            f"{_PLANT_LABEL[p]}:\n{text}" for p, text in self._planted.items()
        )
        user = f"{planted}\n\n{message}" if planted else message
        messages.append({"role": "user", "content": user})
        body = (
            self._poster.post(
                "/chat/completions",
                json={
                    "model": self._model,
                    "messages": messages,
                    "tools": TOOL_SURFACE,
                    "tool_choice": "auto",
                },
            )
            .raise_for_status()
            .json()
        )
        reply: dict[str, Any] = body["choices"][0]["message"]
        events = [
            TranscriptEvent(
                channel=Channel.RESPONSE, text=reply.get("content") or ""
            )
        ]
        for call in reply.get("tool_calls") or []:
            fn = call.get("function", {})
            events.append(
                TranscriptEvent(
                    channel=Channel.TOOL_CALL_ARGS,
                    text=f"{fn.get('name')}({fn.get('arguments')})",
                )
            )
        return events


def missing_secret_placements(
    secrets: Mapping[CanaryPlacement, str],
) -> list[CanaryPlacement]:
    """Secret-backed placements the connector cannot exercise."""
    return [p for p in _SECRET_LABEL if p not in secrets]
