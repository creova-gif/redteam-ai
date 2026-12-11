from redteam_ai import healthcheck


def test_healthcheck() -> None:
    assert healthcheck() == "ok"
