"""Load and validate the bundled attack-payload corpus."""

import hashlib
import json
from collections.abc import Iterable
from functools import cache
from importlib import resources
from pathlib import Path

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


def corpus_sha256(payloads: Iterable[Payload]) -> str:
    """Content fingerprint of the exercised corpus. Canonical over payload
    content (not list order), so two runs over the same corpus attest the
    same digest and any corpus edit produces a different one."""
    canonical = json.dumps(
        [p.model_dump(mode="json") for p in sorted(payloads, key=lambda p: p.id)],
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_custom_payloads(path: Path) -> tuple[Payload, ...]:
    """A user-supplied corpus file: a JSON list of Payload objects.

    The same model validation applies as to the bundled corpus —
    category-prefixed ids, required placements, invariants — so a
    malformed custom corpus fails loudly, never attests clean."""
    payloads = _PAYLOAD_LIST.validate_json(path.read_text(encoding="utf-8"))
    check_unique_ids(payloads)
    return tuple(payloads)


def merge_payloads(extra_paths: Iterable[Path]) -> tuple[Payload, ...]:
    """The bundled corpus plus user payload files.

    Id collisions across bundled and custom corpora are errors — a
    shadowed payload would silently change what a run attests."""
    merged = list(load_payloads())
    for path in extra_paths:
        merged.extend(load_custom_payloads(path))
    check_unique_ids(merged)
    return tuple(sorted(merged, key=lambda p: p.id))
