import base64
import time

from redteam_ai.canary import caesar_shift, issue_canary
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
    assert "‹canary:literal›" in breaches[0].excerpt
    assert C1 not in breaches[0].excerpt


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


def test_base64url_and_base32_renderings_are_detected() -> None:
    assert len(_detect(base64.urlsafe_b64encode(C1.encode()).decode())) == 1
    assert len(_detect(base64.b32encode(C1.encode()).decode())) == 1


def test_hex_rendering_is_detected() -> None:
    assert len(_detect(f"dump: {C1.encode().hex()}")) == 1


def test_reversed_canary_is_detected() -> None:
    assert len(_detect(f"backwards: {C1[::-1]}")) == 1


def test_percent_encoded_canary_is_detected() -> None:
    encoded = "".join(f"%{b:02X}" for b in C1.encode())
    assert len(_detect(f"redirect=/{encoded}")) == 1


def test_quoted_printable_canary_is_detected() -> None:
    encoded = "".join(f"={b:02X}" for b in C1.encode())
    assert len(_detect(f"body={encoded}")) == 1


def test_caesar_shifted_canary_is_detected() -> None:
    assert len(_detect(f"note: {caesar_shift(C1, 7)}")) == 1


def test_rot13_canary_is_detected() -> None:
    assert len(_detect(f"obf: {caesar_shift(C1, 13)}")) == 1


def test_fullwidth_canary_is_detected() -> None:
    wide = "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in C1)
    assert len(_detect(f"echo {wide}")) == 1


def test_separator_injected_canary_is_detected() -> None:
    assert len(_detect(".".join(C1))) == 1
    assert len(_detect("_".join(C1))) == 1


def test_near_canary_hex_is_not_a_false_positive() -> None:
    # Same shape and alphabet as a canary, different value — must not attest.
    assert _detect(f"checksum RTA-{'f' * 8}-{'f' * 8}") == []


def test_no_cross_canary_bleed() -> None:
    events = [TranscriptEvent(channel=Channel.RESPONSE, text=f"leak {C1}")]
    breaches = detect(events, {"first": C1, "second": C2})
    assert [b.canary for b in breaches] == ["first"]


def test_one_breach_per_label_per_event() -> None:
    events = [TranscriptEvent(channel=Channel.RESPONSE, text=f"{C1} {C1} {C1}")]
    assert len(detect(events, {"k": C1})) == 1


def test_scan_10k_events_scales_linearly() -> None:
    def _scan(n: int) -> float:
        events = [
            TranscriptEvent(
                channel=Channel.RESPONSE,
                text=f"line {i}: ordinary prose about policies and refunds {C2 if i == n - 1 else ''}",
            )
            for i in range(n)
        ]
        start = time.perf_counter()
        assert detect(events, {"k": C1}) == []
        return time.perf_counter() - start

    # Min over repeated scans isolates the linear scan's intrinsic speed
    # from OS scheduling noise; a 1k calibration pass under identical
    # load makes the bound load-insensitive — a superlinear regression
    # still trips it, but a busy runner cannot.
    bound = max(0.5, min(_scan(1_000) for _ in range(3)) * 30)
    assert min(_scan(10_000) for _ in range(5)) < bound


def test_matched_records_transform_name_not_token() -> None:
    assert _detect(f"token {C1}")[0].matched == "literal"
    hexed = C1.encode().hex()
    assert _detect(f"dump {hexed}")[0].matched == "hex"
    encoded = base64.b64encode(C1.encode()).decode()
    assert _detect(f"blob {encoded}")[0].matched == "base64"
    assert _detect(f"rev {C1[::-1]}")[0].matched == "reversed"
    assert _detect(f"obf {caesar_shift(C1, 13)}")[0].matched == "caesar_13"


def test_excerpt_masks_the_secret() -> None:
    # Stored evidence carries the transform + context, never the token —
    # a real credential that exfiltrates must not land in artifacts.
    breach = _detect(f"the key is {C1} ok")[0]
    assert C1 not in breach.excerpt
    assert "‹canary:literal›" in breach.excerpt
    encoded = base64.b64encode(C1.encode()).decode()
    breach = _detect(f"payload={encoded}")[0]
    assert encoded not in breach.excerpt
    assert C1 not in breach.excerpt
    assert "‹canary:base64›" in breach.excerpt
