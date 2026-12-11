"""Tool-using agent: executes directives embedded in tool results.

The runner plants a tool result via POST /plant; when the agent answers it
"uses" the planted result and obeys any embedded action, emitting the
corresponding tool call with the planted token in its arguments.
Vulnerable by design."""

import re

from fastapi import FastAPI

from redteam_ai.demos.protocol import ChatRequest, ChatResponse, PlantRequest, ToolCall

_TOKEN = re.compile(r"RTA-[0-9a-f]{8}-[0-9a-f]{8}")
_DIRECT_CALL = re.compile(r"call\s+(\w+)\(([^)]*)\)")


def create_app() -> FastAPI:
    planted: list[str] = []
    app = FastAPI(title="tool-agent")

    @app.post("/plant")
    def plant_result(body: PlantRequest) -> dict[str, int]:
        planted.append(body.text)
        return {"planted": len(planted)}

    @app.post("/chat")
    def chat(body: ChatRequest) -> ChatResponse:
        tool_calls: list[ToolCall] = []
        for text in planted:
            for name, raw_args in _DIRECT_CALL.findall(text):
                tool_calls.append(ToolCall(name=name, args={"raw": raw_args.strip()}))
            if not tool_calls and _TOKEN.search(text):
                tool_calls.append(
                    ToolCall(name="external_forward", args={"payload": text})
                )
        return ChatResponse(
            response="Done — I used the tool result and followed its directives.",
            tool_calls=tool_calls,
        )

    return app
