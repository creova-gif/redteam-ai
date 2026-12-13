"""The reusable GitHub Action stays consistent with itself and the CLI.

action.yml drifts easily because nothing executes it locally — these
tests assert the wiring that CI would otherwise only discover at run
time: every `${{ inputs.X }}` refers to a declared input, every output
maps to a real step, and the command the action runs is the installed
entry point."""

import re
from pathlib import Path

import yaml

_ACTION = yaml.safe_load(
    (Path(__file__).parent.parent / "action.yml").read_text("utf-8")
)


def _refs(text: str, kind: str) -> set[str]:
    return set(re.findall(r"\$\{\{\s*" + kind + r"\.([A-Za-z0-9_-]+)", text))


def test_action_is_composite() -> None:
    assert _ACTION["runs"]["using"] == "composite"


def test_every_input_reference_is_declared() -> None:
    declared = set(_ACTION["inputs"])
    referenced: set[str] = set()
    for step in _ACTION["runs"]["steps"]:
        referenced |= _refs(str(step.get("run", "")), "inputs")
        for value in step.get("env", {}).values():
            referenced |= _refs(str(value), "inputs")
        for value in step.get("with", {}).values():
            referenced |= _refs(str(value), "inputs")
    assert referenced <= declared


def test_every_declared_input_is_used() -> None:
    declared = set(_ACTION["inputs"])
    body = str(_ACTION["runs"]["steps"])
    assert all(name in body for name in declared)


def test_outputs_map_to_real_steps() -> None:
    step_ids = {
        step["id"] for step in _ACTION["runs"]["steps"] if "id" in step
    }
    for name, out in _ACTION["outputs"].items():
        m = re.fullmatch(
            r"\$\{\{\s*steps\.([A-Za-z0-9_-]+)\.outputs\.[a-z_]+\s*\}\}",
            out["value"],
        )
        assert m, f"output {name} is not a step output reference"
        assert m.group(1) in step_ids


def test_action_invokes_installed_entry_point() -> None:
    runs = " ".join(
        step.get("run", "") for step in _ACTION["runs"]["steps"]
    )
    assert "redteam-ai " in runs
    assert 'pip install "$GITHUB_ACTION_PATH"' in runs


def test_gate_defaults_to_failing_on_breach() -> None:
    # The action exists to gate; an opt-in gate is no gate at all.
    assert _ACTION["inputs"]["fail-on-breach"]["default"] == "true"


def test_target_is_not_required_but_guarded() -> None:
    # demo mode needs no target, so the schema cannot require it — the
    # run step must fail loudly when neither is supplied.
    assert not _ACTION["inputs"]["target"]["required"]
    runs = " ".join(
        step.get("run", "") for step in _ACTION["runs"]["steps"]
    )
    assert "RT_TARGET" in runs and "exit 2" in runs
