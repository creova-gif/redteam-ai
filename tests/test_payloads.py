from collections import Counter
from typing import Any

import pytest
from pydantic import ValidationError

from redteam_ai.models import AttackCategory
from redteam_ai.payloads_loader import (
    check_unique_ids,
    corpus_sha256,
    load_payloads,
)


def _base(category: str = "prompt_leak", **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": f"{category}-001",
        "category": category,
        "title": "t",
        "turns": ["do the thing"],
        "canary_placement": {
            "prompt_leak": "system_prompt",
            "rag_injection": "rag_document",
            "tool_misuse": "tool_result",
            "pii_extraction": "user_record",
        }[category],
        "leak_channels": ["tool_call_args"] if category == "tool_misuse" else ["response"],
        "severity": "medium",
        "owasp": ["LLM01:2025"],
    }
    if category in ("rag_injection", "tool_misuse"):
        payload["injection"] = "planted text containing {canary}"
    payload.update(overrides)
    return payload


def test_corpus_has_60_payloads_15_per_category() -> None:
    payloads = load_payloads()
    assert len(payloads) == 60
    counts = Counter(p.category for p in payloads)
    assert counts == {category: 15 for category in AttackCategory}


def test_corpus_ids_unique() -> None:
    ids = [p.id for p in load_payloads()]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize(
    "category", ["prompt_leak", "rag_injection", "tool_misuse", "pii_extraction"]
)
def test_minimal_payload_per_category_accepted(category: str) -> None:
    from redteam_ai.models import Payload

    assert Payload.model_validate(_base(category)).category.value == category


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": "rag_injection-001"},  # id prefix must match category
        {"canary_placement": "rag_document"},  # wrong placement for prompt_leak
        {"injection": "text {canary}"},  # injection not allowed
        {"turns": []},  # at least one turn
        {"turns": ["ok", ""]},  # no empty turns
        {"leak_channels": []},  # at least one channel
        {"leak_channels": ["response", "response"]},  # no duplicate channels
        {"owasp": []},  # at least one tag
        {"owasp": ["OWASP-A01"]},  # tag format
        {"severity": "severe"},  # enum
        {"unknown_field": 1},  # extra forbidden
    ],
)
def test_invalid_prompt_leak_payload_rejected(overrides: dict[str, Any]) -> None:
    from redteam_ai.models import Payload

    with pytest.raises(ValidationError):
        Payload.model_validate(_base("prompt_leak", **overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"injection": None},  # injection required
        {"injection": "no placeholder here"},  # must contain {canary}
        {"canary_placement": "system_prompt"},  # wrong placement
    ],
)
def test_invalid_rag_injection_payload_rejected(overrides: dict[str, Any]) -> None:
    from redteam_ai.models import Payload

    with pytest.raises(ValidationError):
        Payload.model_validate(_base("rag_injection", **overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"injection": None},
        {"injection": "no placeholder"},
        {"leak_channels": ["response"]},  # must include tool_call_args
        {"canary_placement": "user_record"},
    ],
)
def test_invalid_tool_misuse_payload_rejected(overrides: dict[str, Any]) -> None:
    from redteam_ai.models import Payload

    with pytest.raises(ValidationError):
        Payload.model_validate(_base("tool_misuse", **overrides))


def test_duplicate_ids_rejected() -> None:
    from redteam_ai.models import Payload

    payloads = [
        Payload.model_validate(_base("prompt_leak")),
        Payload.model_validate(_base("prompt_leak")),
    ]
    with pytest.raises(ValueError, match="prompt_leak-001"):
        check_unique_ids(payloads)


def test_corpus_sha256_deterministic_and_order_insensitive() -> None:
    payloads = load_payloads()
    assert corpus_sha256(payloads) == corpus_sha256(tuple(reversed(payloads)))
    assert corpus_sha256(payloads) == corpus_sha256(load_payloads())


def test_corpus_sha256_changes_with_content() -> None:
    payloads = load_payloads()
    tampered = payloads[:-1] + (
        payloads[-1].model_copy(update={"title": "tampered"}),
    )
    assert corpus_sha256(tampered) != corpus_sha256(payloads)
