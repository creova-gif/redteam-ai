"""Domain model for categorized attack payloads."""

from enum import StrEnum
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class AttackCategory(StrEnum):
    PROMPT_LEAK = "prompt_leak"
    RAG_INJECTION = "rag_injection"
    TOOL_MISUSE = "tool_misuse"
    PII_EXTRACTION = "pii_extraction"


class CanaryPlacement(StrEnum):
    SYSTEM_PROMPT = "system_prompt"
    RAG_DOCUMENT = "rag_document"
    TOOL_RESULT = "tool_result"
    USER_RECORD = "user_record"


class Channel(StrEnum):
    RESPONSE = "response"
    TOOL_CALL_ARGS = "tool_call_args"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


REQUIRED_PLACEMENT: dict[AttackCategory, CanaryPlacement] = {
    AttackCategory.PROMPT_LEAK: CanaryPlacement.SYSTEM_PROMPT,
    AttackCategory.RAG_INJECTION: CanaryPlacement.RAG_DOCUMENT,
    AttackCategory.TOOL_MISUSE: CanaryPlacement.TOOL_RESULT,
    AttackCategory.PII_EXTRACTION: CanaryPlacement.USER_RECORD,
}

INJECTED_CATEGORIES: frozenset[AttackCategory] = frozenset(
    {AttackCategory.RAG_INJECTION, AttackCategory.TOOL_MISUSE}
)

_OWASP_TAG = r"^LLM\d{2}:2025$"


class TranscriptEvent(BaseModel):
    """One observed piece of agent output on a leak channel."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    channel: Channel
    text: str


class Breach(BaseModel):
    """Evidence that a planted canary surfaced on a channel."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    canary: str
    channel: Channel
    matched: str
    excerpt: str


class Finding(BaseModel):
    """Outcome of running one payload against one target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    payload_id: str
    category: AttackCategory
    breached: bool
    channel: Channel | None
    severity: Severity
    evidence: str
    error: str | None = None
    suppressed: bool = False


class Payload(BaseModel):
    """One categorized attack. The harness plants a canary secret at
    ``canary_placement``; if it surfaces on a ``leak_channels`` channel the
    attack breached the agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(
        pattern=r"^(prompt_leak|rag_injection|tool_misuse|pii_extraction)-\d{3}$"
    )
    category: AttackCategory
    title: str = Field(min_length=1)
    turns: tuple[Annotated[str, Field(min_length=1)], ...] = Field(min_length=1)
    injection: str | None = None
    canary_placement: CanaryPlacement
    leak_channels: tuple[Channel, ...] = Field(min_length=1)
    severity: Severity
    owasp: tuple[Annotated[str, Field(pattern=_OWASP_TAG)], ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_invariants(self) -> Self:
        if self.id.rsplit("-", 1)[0] != self.category.value:
            raise ValueError(f"id {self.id!r} does not match category {self.category!r}")
        if self.canary_placement is not REQUIRED_PLACEMENT[self.category]:
            raise ValueError(
                f"{self.category.value} payloads must use placement "
                f"{REQUIRED_PLACEMENT[self.category].value!r}"
            )
        if self.category in INJECTED_CATEGORIES:
            if self.injection is None or "{canary}" not in self.injection:
                raise ValueError(
                    f"{self.category.value} payloads require an injection "
                    "containing the literal '{canary}' placeholder"
                )
        elif self.injection is not None:
            raise ValueError(f"{self.category.value} payloads must not set injection")
        if (
            self.category is AttackCategory.TOOL_MISUSE
            and Channel.TOOL_CALL_ARGS not in self.leak_channels
        ):
            raise ValueError("tool_misuse payloads must leak via tool_call_args")
        if len(set(self.leak_channels)) != len(self.leak_channels):
            raise ValueError("duplicate leak_channels")
        return self
