# redteam-ai — Execution Checklist

- [x] Curate 40 categorized attack payloads across prompt leak, indirect RAG injection, tool misuse, and PII extraction
- [x] Implement deterministic canary-token breach detectors (zero LLM-judge flakiness)
- [x] Build 3 intentionally vulnerable FastAPI demo agents and verify >=95% detection recall
- [x] Output structured Markdown/JSON vulnerability report + GitHub Actions PR security gate

## 30-Day Horizon (M1 → M2)

- [x] Deterministic core workflow engine with schema validation + tamper-evident audit logging
- [x] Reproducible benchmark harness in `benchmarks/` vs baseline proxies
- [x] STRIDE security baseline + automated invariant test gates

## 90-Day Horizon (M2 → M3)

- [x] Runner failure-recovery: per-payload errors become findings; suite never crashes on a misbehaving target
- [x] IP provenance register + coverage-enforced evals manifest
- [ ] Priced laboratory-tier eval vs a real LLM-judge baseline (harness ready: `python -m redteam_ai.benchmark --judge`, needs JUDGE_* env)
- [x] Held-out payload set not used in development (guards corpus overfitting)
- [x] Multi-run persistence: console serves runs from `runs/` dirs on the CI report contract (`python -m redteam_ai.console`)
- [x] Target protocol (`docs/target-protocol.md`) + loopback custom-target scanning and per-run audit chains in the console
- [x] Run-diff: new-breach/resolved/error transitions between runs (`src/redteam_ai/diff.py`, console + API)
- [x] First `ee/` pack: OWASP LLM Top-10 compliance report per run (`src/ee/compliance.py`, console + API, deletes cleanly)
- [x] `ee/` license attestation: every compliance artifact stamps `licensed`; UNLICENSED banner without `SORVEX_LICENSE_KEY` (`src/ee/license_check.py`)
- [x] Second `ee/` pack: EU AI Act obligation mapping (Art. 15/9/55) per run (`src/ee/eu_ai_act.py`, console + API)
- [x] SARIF 2.1.0 export: `--sarif` CLI flag + `/api/runs/{id}/sarif` — GitHub code-scanning interop (`src/redteam_ai/sarif.py`)
- [x] First enterprise connector: `--connector openai` scans any OpenAI-compatible `/chat/completions` endpoint (vLLM/llama.cpp = offline-capable)
- [x] Second connector: `--connector anthropic` scans `POST /v1/messages` — shared `connectors/base.py` injection context
- [x] Dashboard trend strip: last-30-runs verdict bars for visible recall drift + `--diff` CLI regression gate (exit 2 on new breaches / newly-erroring payloads)
- [x] Real packaging: hatchling `pip install .` → `redteam-ai` + `redteam-ai-console` entry points; wheel ships payload corpus, excludes `ee/` (verified end-to-end)
- [x] Reusable GitHub Action (`action.yml`): composite `uses:` step wrapping install → scan → outputs → artifact upload; consistency enforced by tests (verified arg-assembly end-to-end)
- [x] Custom corpus: `--payloads FILE` merges user payloads into the bundled corpus (CLI + console `payloads_path`); schema-validated, id collisions are errors
- [x] Offline audit verification: `--verify-audit FILE` exits 2 on broken chains (also hardened verify() against blank lines)
- [x] JUnit XML export: `--junit` CLI flag + `/api/runs/{id}/junit` — Jenkins/GitLab test-pane interop (`src/redteam_ai/junit.py`)
- [x] Corpus expansion: 20 payloads merged into `src/redteam_ai/payloads/` (corpus now 60, ids -101..-105; held-out range preserved) — verified 60/60 on demos
- [x] MCP connector: malicious MCP tool-server harness (`--connector mcp`), tool-result injection over streamable-HTTP JSON-RPC, stub MCP-consuming demo agent (`src/redteam_ai/mcp.py`)
- [ ] Held-out corpus expansion: 8-payload draft staged at `docs/review/heldout-expansion.json` (verified 8/8 vs demos, ids disjoint) — **awaiting review**
