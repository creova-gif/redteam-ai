"""The provenance manifest must cover every corpus and artifact file."""

import json
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def _manifest() -> dict:
    return json.loads((_ROOT / "evals" / "MANIFEST.json").read_text())


def test_manifest_covers_every_payload_file() -> None:
    listed = {
        file
        for ds in _manifest()["datasets"]
        if ds["path"] == "src/redteam_ai/payloads"
        for file in ds.get("files", [])
    }
    on_disk = {
        p.name for p in (_ROOT / "src" / "redteam_ai" / "payloads").glob("*.json")
    }
    assert listed == on_disk


def test_manifest_covers_generated_artifacts() -> None:
    listed = {
        ds["path"]
        for ds in _manifest()["datasets"]
        if "generated_by" in ds
    }
    generated = {
        str(p.relative_to(_ROOT))
        for pattern in ("evals/*.json", "benchmarks/results/*.json")
        for p in _ROOT.glob(pattern)
        if p.name != "MANIFEST.json"
    }
    assert generated <= listed
