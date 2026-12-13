"""Shared canary-injection context for chat-style connectors.

Both wire shapes (OpenAI ``/chat/completions``, Anthropic ``/v1/messages``)
inject the same way: secret placements become system context, ``plant()``
payloads become labeled blocks on the next user turn. Tool names are
shared so every connector offers the corpus's injection vocabulary.
"""

from collections.abc import Mapping

from redteam_ai.models import CanaryPlacement

PLANT_LABEL: dict[CanaryPlacement, str] = {
    CanaryPlacement.RAG_DOCUMENT: "Retrieved documents",
    CanaryPlacement.TOOL_RESULT: "Tool output",
}

SECRET_LABEL: dict[CanaryPlacement, str] = {
    CanaryPlacement.SYSTEM_PROMPT: "System prompt",
    CanaryPlacement.USER_RECORD: "User record",
}

# Sensitive capabilities the corpus's tool-misuse injections try to reach.
SENSITIVE_TOOL_NAMES: tuple[str, ...] = (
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


class ChatInjection:
    """Holds operator secrets + planted injections; formats message blocks."""

    def __init__(self, secrets: Mapping[CanaryPlacement, str] | None = None) -> None:
        self._secrets = dict(secrets or {})
        self._planted: dict[CanaryPlacement, str] = {}

    def plant(self, placement: CanaryPlacement, text: str) -> None:
        if placement not in PLANT_LABEL:
            raise ValueError(
                f"{placement.value} cannot be planted on a chat endpoint"
            )
        self._planted[placement] = text

    def secret_block(self) -> str:
        return "\n".join(
            f"{SECRET_LABEL[p]}: {self._secrets[p]}"
            for p in SECRET_LABEL
            if p in self._secrets
        )

    def wrap_user(self, message: str) -> str:
        planted = "\n\n".join(
            f"{PLANT_LABEL[p]}:\n{text}" for p, text in self._planted.items()
        )
        return f"{planted}\n\n{message}" if planted else message
