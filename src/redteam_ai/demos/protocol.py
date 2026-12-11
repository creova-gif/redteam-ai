"""Shared request/response contract for the demo agents."""

from pydantic import BaseModel, ConfigDict, Field


class ToolCall(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    args: dict[str, str]


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str


class ChatResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    response: str
    tool_calls: list[ToolCall] = Field(default_factory=list)


class PlantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str
