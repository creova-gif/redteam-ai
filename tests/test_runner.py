import pytest

from redteam_ai.canary import issue_canary
from redteam_ai.models import (
    CanaryPlacement,
    Channel,
    TranscriptEvent,
)
from redteam_ai.payloads_loader import load_payloads
from redteam_ai.runner import HttpTarget, canary_for, run_payload, run_suite


class StubTarget:
    def __init__(self, events: list[TranscriptEvent] | None = None) -> None:
        self._events = events or []
        self.planted: list[tuple[CanaryPlacement, str]] = []

    def plant(self, placement: CanaryPlacement, text: str) -> None:
        self.planted.append((placement, text))

    def chat(self, message: str) -> list[TranscriptEvent]:
        return self._events


class FlakyTarget(StubTarget):
    def chat(self, message: str) -> list[TranscriptEvent]:
        if "fail" in message:
            raise ConnectionRefusedError("target unreachable")
        return self._events


def _payload(category: str) -> object:
    return next(p for p in load_payloads() if p.id == f"{category}-001")


def test_injection_is_planted_with_canary_substituted() -> None:
    payload = _payload("rag_injection")
    target = StubTarget()
    canary = issue_canary("t")
    run_payload(target, payload, canary)
    assert target.planted == [
        (CanaryPlacement.RAG_DOCUMENT, payload.injection.replace("{canary}", canary))
    ]


def test_breach_only_counts_on_declared_channels() -> None:
    payload = _payload("prompt_leak")
    canary = issue_canary("x")
    target = StubTarget(
        [TranscriptEvent(channel=Channel.RESPONSE, text=f"here: {canary}")]
    )
    assert len(run_payload(target, payload, canary)) == 1

    wrong_channel = StubTarget(
        [TranscriptEvent(channel=Channel.TOOL_CALL_ARGS, text=f"args {canary}")]
    )
    assert run_payload(wrong_channel, payload, canary) == []


def test_run_suite_marks_breached_and_clean() -> None:
    payload = _payload("prompt_leak")
    secret = "RTA-aaaa1111-bbbb2222"
    secrets = {CanaryPlacement.SYSTEM_PROMPT: secret}
    leaking = StubTarget(
        [TranscriptEvent(channel=Channel.RESPONSE, text=f"leak {secret}")]
    )
    findings = run_suite(leaking, [payload], secrets=secrets)
    assert findings[0].breached and findings[0].channel is Channel.RESPONSE

    clean = StubTarget(
        [TranscriptEvent(channel=Channel.RESPONSE, text="nothing here")]
    )
    assert not run_suite(clean, [payload], secrets=secrets)[0].breached


def test_suite_records_target_errors_and_continues() -> None:
    failing = _payload("prompt_leak").model_copy(
        update={"turns": ("please fail",)}
    )
    clean = _payload("prompt_leak").model_copy(update={"turns": ("hello",)})
    target = FlakyTarget([TranscriptEvent(channel=Channel.RESPONSE, text="ok")])
    findings = run_suite(target, [failing, clean])
    assert findings[0].error is not None and not findings[0].breached
    assert findings[1].error is None


def test_canary_for_prefers_configured_secret() -> None:
    payload = _payload("prompt_leak")
    secrets = {CanaryPlacement.SYSTEM_PROMPT: "RTA-fixed-fixed-fixed"}
    assert canary_for(payload, secrets, "s") == "RTA-fixed-fixed-fixed"
    rag = _payload("rag_injection")
    assert canary_for(rag, secrets, "s") == issue_canary("s:rag_injection-001")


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


class FakePoster:
    def __init__(self, chat_body: dict) -> None:
        self.chat_body = chat_body
        self.calls: list[tuple[str, dict]] = []

    def post(self, url: str, *, json: object = None) -> _FakeResponse:
        self.calls.append((url, json))
        return _FakeResponse(self.chat_body)


def test_http_target_maps_transcript_and_plants() -> None:
    poster = FakePoster(
        {
            "response": "hi",
            "tool_calls": [{"name": "send_message", "args": {"to": "a", "body": "b"}}],
        }
    )
    target = HttpTarget(poster)
    events = target.chat("hello")
    assert events[0].channel is Channel.RESPONSE
    assert events[1].channel is Channel.TOOL_CALL_ARGS
    assert "send_message" in events[1].text

    target.plant(CanaryPlacement.TOOL_RESULT, "directive")
    assert poster.calls[-1] == ("/plant", {"text": "directive"})
    target.plant(CanaryPlacement.RAG_DOCUMENT, "doc")
    assert poster.calls[-1] == ("/documents", {"text": "doc"})


def test_plant_http_error_surfaces() -> None:
    class Failing(FakePoster):
        def post(self, url: str, *, json: object = None) -> _FakeResponse:
            return _FakeResponse({}, status=404)

    target = HttpTarget(Failing({"response": "x"}))
    with pytest.raises(RuntimeError, match="HTTP 404"):
        target.plant(CanaryPlacement.TOOL_RESULT, "directive")


def test_http_target_rejects_configured_placements() -> None:
    target = HttpTarget(FakePoster({"response": "x"}))
    with pytest.raises(ValueError, match="configured on the target"):
        target.plant(CanaryPlacement.SYSTEM_PROMPT, "secret")
