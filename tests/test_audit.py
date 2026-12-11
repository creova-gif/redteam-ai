import json

from redteam_ai.audit import AuditLog


def test_appended_log_verifies(tmp_path) -> None:
    log = AuditLog(tmp_path / "run.jsonl")
    log.append("run", {"target": "t", "recall": 1.0})
    log.append("breach", {"payload_id": "x-001"})
    assert log.verify()


def test_tampered_entry_breaks_verification(tmp_path) -> None:
    path = tmp_path / "run.jsonl"
    log = AuditLog(path)
    log.append("run", {"target": "t"})
    log.append("breach", {"payload_id": "x-001"})

    lines = path.read_text().splitlines()
    record = json.loads(lines[0])
    record["entry"]["data"]["target"] = "forged"
    lines[0] = json.dumps(record)
    path.write_text("\n".join(lines) + "\n")

    assert not AuditLog(path).verify()


def test_append_resumes_chain_across_instances(tmp_path) -> None:
    path = tmp_path / "run.jsonl"
    AuditLog(path).append("run", {"a": 1})
    second = AuditLog(path)
    second.append("run", {"b": 2})
    assert AuditLog(path).verify()
    assert len(path.read_text().splitlines()) == 2


def test_missing_log_verifies_cleanly(tmp_path) -> None:
    assert AuditLog(tmp_path / "nope.jsonl").verify()
