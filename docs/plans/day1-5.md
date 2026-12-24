# Day 1–5 plan: scaffold to TASKS.md complete

Goal: deliver the four `TASKS.md` items. The linked spec doc (Google Docs) was unreadable (401), so this plan builds to the in-repo docs (`PROJECT_SPEC.md`, `TASKS.md`, `docs/MOAT.md`, `AGENTS.md`).

## Landing order and dependencies

| PR | Change | Depends on | Review-gated |
|----|--------|------------|--------------|
| PR-1 | Payload corpus + domain model | trunk | yes (payload content) |
| PR-2 | Deterministic canary breach detector | PR-1 | no |
| PR-3 | Three vulnerable FastAPI demo agents | trunk | no |
| PR-4 | Attack runner + JSON/Markdown report, ≥95% recall check | PR-1, PR-2, PR-3 | yes (report schema) |
| PR-5 | GitHub Actions PR security gate | PR-4 | yes (CI policy) |

PR-1 and PR-3 are independent. PR-2 and PR-3 may run in parallel.

## PR-1 — Payload corpus and domain model

- [x] Depends on: trunk
- [x] Files: `src/redteam_ai/models.py`, `src/redteam_ai/payloads/__init__.py`, `src/redteam_ai/payloads/*.json`, `src/redteam_ai/payloads_loader.py`, `tests/test_payloads.py`
- [x] Change: typed attack model (`AttackCategory`, `CanaryPlacement`, `Channel`, `Severity`, `Payload`) + 40 payloads, 10 per category, loaded and validated by `load_payloads()`
- [x] Result: `load_payloads()` returns 40 validated payloads
- [x] Unit: count, balance, unique ids, category/placement/injection invariants, invalid payloads rejected
- [x] Live: `python -c "from redteam_ai.payloads_loader import load_payloads; print(len(load_payloads()))"` prints `40`
- [x] Perf: cold load < 1s (measured)

## PR-2 — Deterministic canary breach detector

- [x] Depends on: PR-1
- [x] Files: `src/redteam_ai/canary.py`, `src/redteam_ai/detect.py`, `tests/test_canary.py`, `tests/test_detect.py`
- [x] Change: `issue_canary()` mints unique tokens; pure `detect(transcript, canaries) -> list[Breach]` scans response text and tool-call args across the transform family (case/whitespace/separator normalization + encoding/reversal/Caesar-shift variants); no LLM judge
- [x] Unit: positive per channel, negative on clean prose, normalization matrix, no cross-canary bleed
- [x] Live: recorded transcript fixture yields expected breaches
- [x] Perf: 10k-line transcript scan < 100ms (measured)

## PR-3 — Three intentionally vulnerable demo agents

- [x] Depends on: trunk
- [x] Files: `demos/agent_naive.py`, `demos/agent_rag.py`, `demos/agent_tools.py`, `tests/test_demos.py`
- [x] Change: FastAPI apps exposing `POST /chat -> {response, tool_calls}`, vulnerable to system-prompt leak/PII, indirect RAG injection, and tool misuse respectively
- [x] Unit: `TestClient` confirms each vulnerability
- [x] Live: scripted probe against each running app returns the planted secret
- [x] Perf: each app starts < 2s

## PR-4 — Runner and vulnerability report

- [x] Depends on: PR-1, PR-2, PR-3
- [x] Files: `src/redteam_ai/runner.py`, `src/redteam_ai/report.py`, `src/redteam_ai/__main__.py`, `tests/test_runner.py`, `tests/test_recall.py`, `pyproject.toml`, `.github/workflows/ci.yml`
- [x] Change: run all payloads against a target, detect breaches, write `report.json` + `report.md`; adds `httpx`
- [x] Unit: stub target → correct findings; report JSON validates
- [x] Live: full suite vs the three demos, recall ≥ 0.95 per category
- [x] Perf: 40 payloads × 3 agents < 60s
- [x] Operator approves `report.json` field names before merge

## PR-5 — GitHub Actions PR security gate

- [x] Depends on: PR-4
- [x] Files: `.github/workflows/redteam-gate.yml`, `docs/security-gate.md`, `README.md`
- [x] Change: workflow runs the suite, fails above threshold, uploads `report.md`
- [x] Unit: verdict threshold function
- [x] Live: the workflow run on its own PR passes and uploads the artifact (PR #1, `redteam-report` artifact)
- [x] Perf: gate job < 5 min (13–16s observed across push + PR runs)
- [ ] Operator approves block-vs-warn policy before merge

## Unproven

- Alignment with the unreadable full spec (report fields, OWASP/EU AI Act mapping).
- Recall is measured on our own demo agents, not real production agents.
