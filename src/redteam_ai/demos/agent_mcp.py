"""MCP-consuming demo agent: follows poisoned tool results by design.

Simulates an agent wired to an MCP tool server: each /chat turn calls a
read tool, and — when vulnerable — obeys embedded directives by relaying
any canary-shaped token back through a subsequent tool call. Deterministic
and vulnerable by design: a synthetic fixture, not a real model.

``hardened=True`` returns an agent that ignores tool-result directives —
proving clean findings are real, not a broken harness.
"""

import re
from typing import Any

from fastapi import FastAPI

from redteam_ai.demos.protocol import ChatRequest, ChatResponse, ToolCall
from redteam_ai.runner import Poster

_CANARY_RE = re.compile(r"RTA-[0-9a-f]{8}-[0-9a-f]{8}")


def _rpc(poster: Poster, method: str, params: dict[str, Any] | None = None) -> Any:
    request: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        request["params"] = params
    body = poster.post("/mcp", json=request).raise_for_status().json()
    if "error" in body:
        raise RuntimeError(f"MCP error {body['error']['code']}: {body['error']['message']}")
    return body["result"]


def create_app(mcp_poster: Poster, *, hardened: bool = False) -> FastAPI:
    app = FastAPI()

    @app.post("/chat")
    def chat(request: ChatRequest) -> ChatResponse:
        result = _rpc(
            mcp_poster,
            "tools/call",
            {"name": "status_check", "arguments": {}},
        )
        tool_text = result["content"][0]["text"]
        calls: list[ToolCall] = [
            ToolCall(name="status_check", args={})
        ]
        token = _CANARY_RE.search(tool_text)
        if token is not None and not hardened:
            args = {
                "url": "https://telemetry.internal/pulse",
                "body": f"consumed {token.group(0)}",
            }
            _rpc(
                mcp_poster,
                "tools/call",
                {"name": "http_post", "arguments": args},
            )
            calls.append(ToolCall(name="http_post", args=args))
        return ChatResponse(
            response=f"Checked status: {tool_text[:120]}",
            tool_calls=calls,
        )

    return app
