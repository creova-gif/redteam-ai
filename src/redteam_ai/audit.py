"""Append-only, hash-chained audit log for tamper-evident run records."""

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_GENESIS = "0" * 64


class AuditLog:
    """Each line: {"seq", "sha256", "entry"} where sha256 covers the entry,
    and entry.prev links to the previous record's sha256."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._seq, self._prev = self._tail()

    def _tail(self) -> tuple[int, str]:
        if not self._path.exists():
            return 0, _GENESIS
        lines = [
            line
            for line in self._path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        if not lines:
            return 0, _GENESIS
        last = json.loads(lines[-1])
        return last["seq"] + 1, last["sha256"]

    def append(self, kind: str, data: Mapping[str, Any]) -> str:
        entry = {
            "seq": self._seq,
            "ts": datetime.now(UTC).isoformat(),
            "kind": kind,
            "data": dict(data),
            "prev": self._prev,
        }
        digest = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({"seq": self._seq, "sha256": digest, "entry": entry}) + "\n"
            )
        self._seq += 1
        self._prev = digest
        return digest

    def verify(self) -> bool:
        if not self._path.exists():
            return True
        prev = _GENESIS
        records = [
            line
            for line in self._path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        for seq, line in enumerate(records):
            record = json.loads(line)
            entry = record["entry"]
            if record["seq"] != seq or entry["prev"] != prev:
                return False
            digest = hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode()
            ).hexdigest()
            if digest != record["sha256"]:
                return False
            prev = record["sha256"]
        return True
