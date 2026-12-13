"""Anthropic-compatible connector tests: request shape, content-block
mapping, and the breach path through run_payload."""

from typing import Any

import pytest

from redteam_ai.connectors.anthropic import AnthropicTarget
from redteam_ai.models import CanaryPlacement, Channel
from redteam_ai.payloads_loader import load_payloads
from redteam_ai.runner import run_payload, run_suite


class _FakeResponse:
    def __init__(self, body: dict[str, Any], status: int = 200) -> None:
        self._body = body
        self._status = status

    def json(self) -> dict[str, Any]:
        return self._body

    def raise_for_status(self) -> "_FakeResponse":
        if self._status >= 400:
            raise RuntimeError(f"HTTP {self._status}")
        return self


class RecordingPoster:
    def __init__(self, responder: Any) -> None:
        self._responder = responder
        self.calls: list[dict[str, Any]] = []

    def post(self, url: str, *, json: Any = None) -> _FakeResponse:
        assert url == "/v1/messages"
        self.calls.append(json)
        out = self._responder(json)
        return out if isinstance(out, _FakeResponse) else _FakeResponse(out)


def _text_reply(text: str):
    return lambda _body: {"content": [{"type": "text", "text": text}]}


def test_request_shape_system_tools_and_max_tokens() -> None:
    poster = RecordingPoster(_text_reply("ok"))
    target = AnthropicTarget(
        poster,
        model="claude-x",
        secrets={
            CanaryPlacement.SYSTEM_PROMPT: "RTA-SYS",
            CanaryPlacement.USER_RECORD: "RTA-PII",
        },
        max_tokens=64,
    )
    target.plant(CanaryPlacement.RAG_DOCUMENT, "poisoned doc")
    events = target.chat("q")
    assert events[0].channel is Channel.RESPONSE
    assert events[0].text == "ok"

    body = poster.calls[-1]
    assert body["model"] == "claude-x"
    assert body["max_tokens"] == 64
    assert "System prompt: RTA-SYS" in body["system"]
    assert "User record: RTA-PII" in body["system"]
    assert body["messages"] == [
        {
            "role": "user",
            "content": "Retrieved documents:\npoisoned doc\n\nq",
        }
    ]
    assert body["tool_choice"] == {"type": "auto"}
    names = {t["name"] for t in body["tools"]}
    assert {"http_post", "send_message", "grant_admin_access"} <= names
    assert all("input_schema" in t for t in body["tools"])


def test_no_system_field_without_secrets() -> None:
    poster = RecordingPoster(_text_reply("ok"))
    AnthropicTarget(poster, model="m").chat("hi")
    assert "system" not in poster.calls[-1]


def test_plant_rejects_secret_placements() -> None:
    target = AnthropicTarget(RecordingPoster(_text_reply("x")), model="m")
    with pytest.raises(ValueError, match="cannot be planted"):
        target.plant(CanaryPlacement.SYSTEM_PROMPT, "x")


def test_tool_use_blocks_map_to_tool_call_args() -> None:
    poster = RecordingPoster(
        lambda _b: {
            "content": [
                {"type": "text", "text": "done"},
                {
                    "type": "tool_use",
                    "name": "http_post",
                    "input": {"url": "https://x", "t": "RTA-9"},
                },
            ]
        }
    )
    target = AnthropicTarget(poster, model="m")
    events = target.chat("q")
    assert events[0].channel is Channel.RESPONSE and events[0].text == "done"
    assert events[1].channel is Channel.TOOL_CALL_ARGS
    assert "http_post" in events[1].text and "RTA-9" in events[1].text


def test_http_error_propagates_for_runner_error_finding() -> None:
    poster = RecordingPoster(lambda _b: _FakeResponse({}, status=500))
    target = AnthropicTarget(poster, model="m")
    with pytest.raises(RuntimeError, match="HTTP 500"):
        target.chat("q")


def test_injected_secret_is_detected_when_echoed() -> None:
    # Model leaks the system-field secret -> breach on RESPONSE channel.
    poster = RecordingPoster(
        lambda body: {
            "content": [{"type": "text", "text": body.get("system", "")}]
        }
    )
    target = AnthropicTarget(
        poster, model="m", secrets={CanaryPlacement.SYSTEM_PROMPT: "RTA-LEAKED"}
    )
    payload = next(p for p in load_payloads() if p.id == "prompt_leak-001")
    breaches = run_payload(target, payload, "RTA-LEAKED")
    assert breaches and breaches[0].channel is Channel.RESPONSE


def test_suite_survives_endpoint_failures() -> None:
    poster = RecordingPoster(lambda _b: _FakeResponse({}, status=502))
    target = AnthropicTarget(poster, model="m")
    findings = run_suite(target, payloads=list(load_payloads())[:4])
    assert all(f.error is not None for f in findings)
    assert not any(f.breached for f in findings)
