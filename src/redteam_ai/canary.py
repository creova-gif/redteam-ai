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


def caesar_shift(text: str, shift: int) -> str:
    """Caesar-shift the lowercase letters of `text` by `shift` positions;
    digits and punctuation pass through. Used both to detect shifted
    exfiltration and to synthesize shifted fixtures."""
    return "".join(
        chr((ord(c) - ord("a") + shift) % 26 + ord("a")) if "a" <= c <= "z" else c
        for c in text.lower()
    )
