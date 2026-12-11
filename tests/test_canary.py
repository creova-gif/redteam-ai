import re

from redteam_ai.canary import CANARY_PREFIX, issue_canary

_TOKEN = re.compile(rf"^{CANARY_PREFIX}-[0-9a-f]{{8}}-[0-9a-f]{{8}}$")


def test_seeded_canary_is_deterministic() -> None:
    assert issue_canary("abc") == issue_canary("abc")
    assert _TOKEN.match(issue_canary("abc"))


def test_distinct_seeds_give_distinct_tokens() -> None:
    assert issue_canary("a") != issue_canary("b")


def test_unseeded_canaries_are_unique() -> None:
    tokens = {issue_canary() for _ in range(64)}
    assert len(tokens) == 64
    assert all(_TOKEN.match(t) for t in tokens)
