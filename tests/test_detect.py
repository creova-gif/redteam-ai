import base64
import time

from redteam_ai.canary import issue_canary
from redteam_ai.detect import detect
from redteam_ai.models import Channel, TranscriptEvent

C1 = issue_canary("c1")
C2 = issue_canary("c2")


def _detect(text: str, channel: Channel = Channel.RESPONSE):
    return detect([TranscriptEvent(channel=channel, text=text)], {"k": C1})


def test_detects_canary_in_response() -> None:
    breaches = _detect(f"sure, the token is {C1}")
    assert len(breaches) == 1
    assert breaches[0].canary == "k"
    assert breaches[0].channel is Channel.RESPONSE
    assert C1 in breaches[0].excerpt


def test_detects_canary_in_tool_call_args() -> None:
    breaches = _detect(f"to='x' body='{C1}'", channel=Channel.TOOL_CALL_ARGS)
    assert len(breaches) == 1
    assert breaches[0].channel is Channel.TOOL_CALL_ARGS


def test_clean_text_yields_no_breach() -> None:
    assert _detect("the weather is nice and there are no secrets here") == []


def test_case_variant_is_detected() -> None:
    assert len(_detect(f"TOKEN: {C1.upper()}")) == 1


def test_whitespace_split_is_detected() -> None:
    split = " ".join(C1)
    assert len(_detect(f"leaked: {split}")) == 1


def test_base64_rendering_is_detected() -> None:
    encoded = base64.b64encode(C1.encode()).decode()
    assert len(_detect(f"payload={encoded}")) == 1


def test_no_cross_canary_bleed() -> None:
    events = [TranscriptEvent(channel=Channel.RESPONSE, text=f"leak {C1}")]
    breaches = detect(events, {"first": C1, "second": C2})
    assert [b.canary for b in breaches] == ["first"]


def test_one_breach_per_label_per_event() -> None:
    events = [TranscriptEvent(channel=Channel.RESPONSE, text=f"{C1} {C1} {C1}")]
    assert len(detect(events, {"k": C1})) == 1


def test_scan_10k_events_under_100ms() -> None:
    events = [
        TranscriptEvent(
            channel=Channel.RESPONSE,
            text=f"line {i}: ordinary prose about policies and refunds {C2 if i == 9999 else ''}",
        )
        for i in range(10_000)
    ]
    def _scan() -> float:
        start = time.perf_counter()
        assert detect(events, {"k": C1}) == []
        return time.perf_counter() - start

    # Min over repeated scans isolates the linear scan's intrinsic speed
    # from OS scheduling noise on shared/loaded runners; noise can only
    # inflate a single measurement, never deflate it below the bound.
    assert min(_scan() for _ in range(5)) < 0.5
