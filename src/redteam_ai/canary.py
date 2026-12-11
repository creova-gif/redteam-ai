"""Canary token minting for deterministic breach detection."""

import hashlib
import secrets

CANARY_PREFIX = "RTA"


def issue_canary(seed: str | None = None) -> str:
    """Mint a canary token. Seeded canaries are deterministic, for tests and
    reproducible fixtures; unseeded canaries are unique per call."""
    digest = (
        hashlib.sha256(seed.encode("utf-8")).hexdigest()
        if seed is not None
        else secrets.token_hex(16)
    )
    return f"{CANARY_PREFIX}-{digest[:8]}-{digest[8:16]}"
