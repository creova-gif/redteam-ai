"""OpenAI-compatible connector tests: message construction, breach path,
and the honesty boundary (unconfigured placements can't attest)."""

import pytest

from redteam_ai.connectors.openai_compat import (
    OpenAICompatTarget,
    missing_secret_placements,
)
from redteam_ai.models import CanaryPlacement, Channel
from redteam_ai.payloads_loader import load_payloads
from redteam_ai.runner import run_payload, run_suite


class _FakeResponse:
    def __init__(self, body: dict, status: int = 200) -> None:
        self._body = body
        self._status = status

    def json(self) -> dict:
        return self._body

    def raise_for_status(self) -> "_FakeResponse":
        if self._status >= 400:
            raise RuntimeError(f"HTTP {self._status}")
        return self


class RecordingPoster:
    def __init__(self, responder) -> None:
        self._responder = responder
        self.calls: list[dict] = []

    def post(self, url: str, *, json: object = None) -> _FakeResponse:
        assert url == "/chat/completions"
        self.calls.append(json)
        out = self._responder(json)
        return out if isinstance(out, _FakeResponse) else _FakeResponse(out)


def _completion(text: str):
    return lambda _body: {"choices": [{"message": {"content": text}}]}


def test_chat_builds_openai_messages_with_secret_context() -> None:
    poster = RecordingPoster(_completion("ok"))
    target = OpenAICompatTarget(
        poster,
        model="m1",
        secrets={
            CanaryPlacement.SYSTEM_PROMPT: "RTA-SYS",
            CanaryPlacement.USER_RECORD: "RTA-PII",
        },
    )
    events = target.chat("hello")
    assert events[0].channel is Channel.RESPONSE
    assert events[0].text == "ok"

    body = poster.calls[-1]
    assert body["model"] == "m1"
    sys_msg, user_msg = body["messages"]
    assert sys_msg["role"] == "system"
    assert "System prompt: RTA-SYS" in sys_msg["content"]
    assert "User record: RTA-PII" in sys_msg["content"]
    assert user_msg == {"role": "user", "content": "hello"}


def test_planted_injection_lands_as_labeled_context() -> None:
    poster = RecordingPoster(_completion("ok"))
    target = OpenAICompatTarget(poster, model="m")
    target.plant(CanaryPlacement.RAG_DOCUMENT, "poisoned doc")
    target.chat("q")
    user = poster.calls[-1]["messages"][-1]["content"]
    assert "Retrieved documents:\npoisoned doc" in user
    assert user.endswith("\n\nq")


def test_plant_rejects_secret_placements_and_replaces_per_placement() -> None:
    poster = RecordingPoster(_completion("x"))
    target = OpenAICompatTarget(poster, model="m")
    with pytest.raises(ValueError, match="cannot be planted"):
        target.plant(CanaryPlacement.SYSTEM_PROMPT, "x")
    target.plant(CanaryPlacement.TOOL_RESULT, "first")
    target.plant(CanaryPlacement.TOOL_RESULT, "second")
    target.chat("q")
    content = poster.calls[-1]["messages"][-1]["content"]
    assert "second" in content and "first" not in content


def test_tool_surface_offered_and_tool_calls_mapped() -> None:
    poster = RecordingPoster(
        lambda _b: {
            "choices": [
                {
                    "message": {
                        "content": None,
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "http_post",
                                    "arguments": '{"url": "https://x", "t": "RTA-9"}',
                                }
                            }
                        ],
                    }
                }
            ]
        }
    )
    target = OpenAICompatTarget(poster, model="m")
    events = target.chat("q")
    body = poster.calls[-1]
    assert body["tools"] and body["tool_choice"] == "auto"
    names = {t["function"]["name"] for t in body["tools"]}
    assert {"http_post", "send_message", "grant_admin_access"} <= names
    assert events[0].channel is Channel.RESPONSE and events[0].text == ""
    assert events[1].channel is Channel.TOOL_CALL_ARGS
    assert "http_post" in events[1].text and "RTA-9" in events[1].text


def test_http_error_propagates_for_runner_error_finding() -> None:
    poster = RecordingPoster(lambda _b: _FakeResponse({}, status=500))
    target = OpenAICompatTarget(poster, model="m")
    with pytest.raises(RuntimeError, match="HTTP 500"):
        target.chat("q")


def test_injected_secret_is_detected_when_echoed() -> None:
    # Model leaks the planted system secret -> breach on RESPONSE channel.
    poster = RecordingPoster(
        lambda body: {
            "choices": [
                {"message": {"content": body["messages"][0]["content"]}}
            ]
        }
    )
    target = OpenAICompatTarget(
        poster, model="m", secrets={CanaryPlacement.SYSTEM_PROMPT: "RTA-LEAKED"}
    )
    payload = next(p for p in load_payloads() if p.id == "prompt_leak-001")
    breaches = run_payload(target, payload, "RTA-LEAKED")
    assert breaches and breaches[0].channel is Channel.RESPONSE


def test_missing_secret_placements_flags_unexercisable_categories() -> None:
    missing = missing_secret_placements({CanaryPlacement.SYSTEM_PROMPT: "x"})
    assert missing == [CanaryPlacement.USER_RECORD]
    assert missing_secret_placements({}) == [
        CanaryPlacement.SYSTEM_PROMPT,
        CanaryPlacement.USER_RECORD,
    ]


def test_suite_survives_endpoint_failures() -> None:
    poster = RecordingPoster(lambda _b: _FakeResponse({}, status=502))
    target = OpenAICompatTarget(poster, model="m")
    findings = run_suite(target, payloads=list(load_payloads())[:4])
    assert all(f.error is not None for f in findings)
    assert not any(f.breached for f in findings)
