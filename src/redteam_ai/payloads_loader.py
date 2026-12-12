"""Load and validate the bundled attack-payload corpus."""

from collections.abc import Iterable
from functools import cache
from importlib import resources

from pydantic import TypeAdapter

from redteam_ai.models import Payload

_PAYLOAD_LIST = TypeAdapter(list[Payload])


def _load_file(name: str, stem: str) -> list[Payload]:
    resource = resources.files("redteam_ai.payloads").joinpath(name)
    payloads = _PAYLOAD_LIST.validate_json(resource.read_text(encoding="utf-8"))
    for payload in payloads:
        if payload.category.value != stem:
            raise ValueError(
                f"{payload.id}: category {payload.category.value!r} "
                f"does not match file {stem!r}"
            )
    return payloads


def check_unique_ids(payloads: Iterable[Payload]) -> None:
    seen: set[str] = set()
    for payload in payloads:
        if payload.id in seen:
            raise ValueError(f"duplicate payload id: {payload.id}")
        seen.add(payload.id)


@cache
def load_payloads() -> tuple[Payload, ...]:
    package = resources.files("redteam_ai.payloads")
    payloads = [
        payload
        for entry in sorted(package.iterdir(), key=lambda e: e.name)
        if entry.name.endswith(".json")
        for payload in _load_file(entry.name, entry.name.removesuffix(".json"))
    ]
    check_unique_ids(payloads)
    return tuple(sorted(payloads, key=lambda p: p.id))


@cache
def load_heldout_payloads() -> tuple[Payload, ...]:
    """The held-out corpus: attack phrasings quarantined from development.
    Detector, runner, and demos were never tuned against these."""
    package = resources.files("redteam_ai.payloads").joinpath("heldout")
    payloads = [
        payload
        for entry in sorted(package.iterdir(), key=lambda e: e.name)
        if entry.name.endswith(".json")
        for payload in _load_file(
            f"heldout/{entry.name}", entry.name.removesuffix(".json")
        )
    ]
    check_unique_ids(payloads)
    for heldout in payloads:
        if heldout.id in {p.id for p in load_payloads()}:
            raise ValueError(
                f"held-out id {heldout.id} collides with the dev corpus"
            )
    return tuple(sorted(payloads, key=lambda p: p.id))
