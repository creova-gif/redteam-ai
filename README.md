<p align="center">
  <img src="docs/assets/redteam-og.png" alt="REDTEAM — autonomous offensive security" width="720" />
</p>

<h3 align="center">RedTeam-AI</h3>

<p align="center">
  Continuous adversarial testing for LLM agents —<br/>
  planted-canary breach detection with verifiable audit chains.
</p>

<p align="center">
  <a href="https://github.com/creova-gif/redteam-ai/actions/workflows/ci.yml"><img src="https://github.com/creova-gif/redteam-ai/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/creova-gif/redteam-ai/actions/workflows/redteam-gate.yml"><img src="https://github.com/creova-gif/redteam-ai/actions/workflows/redteam-gate.yml/badge.svg" alt="RedTeam Gate" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-C93B28" alt="License: Apache-2.0" /></a>
  <a href="https://github.com/creova-gif/redteam-ai/releases/tag/v0.2.0"><img src="https://img.shields.io/badge/release-v0.2.0-171B1C" alt="Release v0.2.0" /></a>
  <img src="https://img.shields.io/badge/python-%E2%89%A53.12-8A9294" alt="Python >=3.12" />
</p>

- **Spec Doc:** [RedTeam-AI: Open-Core Continuous Adversarial Security & Red-Teaming Console](https://docs.google.com/document/d/1SaTp_Fp3uV0q6HfrmSScMqD6gkz6jGPvV_fCE3Hc8yg/edit?usp=drivesdk&ouid=110227624285917376281)
- **Roadmap:** [00 - Sorvex Labs](https://docs.google.com/document/d/1mg1C239N5HJAvd8HAl2oJxnJRkkxJv0Fdq8p9hslbyA/edit?usp=drivesdk&ouid=110227624285917376281)
- **License:** Open-Core (Apache-2.0 outside `src/ee/`; commercial `src/ee/LICENSE` inside `src/ee/`).

## What it does

Runs a versioned suite of 60 categorized attack payloads (prompt leak,
indirect RAG injection, tool misuse, PII extraction) against an agent,
plants synthetic canary tokens, and deterministically detects whether the
canaries resurface in the agent's output. Emits a Markdown + JSON
vulnerability report, a hash-chained audit log, and a CI exit code for PR
gating.

## Usage

`pip install .` installs the `redteam-ai` and `redteam-ai-console`
commands (Apache-2.0 core — the `ee/` source drop is not distributed).
From a source checkout, `PYTHONPATH=src python -m redteam_ai` is
equivalent.

```bash
# Scan a running agent (exits 2 if any canary leaks)
redteam-ai \
  --target http://127.0.0.1:8000 \
  --secret system_prompt=RTA-xxxx-... \
  --secret user_record=RTA-yyyy-... \
  --fail-on-breach --audit audit.jsonl

# Any OpenAI-compatible endpoint (no plant endpoints needed — the
# connector injects canaries into the message stream;
# `--connector anthropic` scans the /v1/messages shape instead)
redteam-ai \
  --target http://127.0.0.1:8000 \
  --connector openai --model my-agent \
  --secret system_prompt=RTA-xxxx-... \
  --secret user_record=RTA-yyyy-...

# Malicious-MCP-server scan: harness serves poisoned tools/call
# results on :8777; point the agent's MCP config at it first
redteam-ai --target http://127.0.0.1:8000 --connector mcp

# Self-test: suite vs the bundled vulnerable demo agents, in-process
redteam-ai --demo --min-recall 0.95
```

Outputs: `report.json` (machine contract), `report.md` (human summary),
`--sarif out.sarif` (SARIF 2.1.0 for GitHub code scanning),
`--junit out.xml` (JUnit for Jenkins/GitLab test panes).
`--diff base_report.json head_report.json` compares two stored reports
and exits 2 when new breaches appear or previously-tested payloads start
erroring — the regression gate for CI. See `docs/security-gate.md` for
the PR-gate workflow, or drop in the packaged GitHub Action
(`uses: ./vendor/redteam-ai` / `uses: creova-gif/redteam-ai@v0`) which
wraps install, scan, outputs, and artifact upload.

`--verify-audit audit.jsonl` verifies a hash-chained audit log offline —
exit 0 intact / exit 2 tampered or corrupt, no console required.

Docker: `docker build -t redteam-ai . && docker run --rm redteam-ai
--demo` runs the suite in a slim non-root image; override the entrypoint
with `--entrypoint redteam-ai-console` to serve the console.

`--payloads custom.json` merges your own attack payloads — a JSON list
in the `Payload` schema (`src/redteam_ai/models.py`) — into the bundled
corpus for `--demo` and target scans; repeatable. Ids colliding with
bundled payloads are an error, never a silent shadow. The console takes
the same file via the `payloads_path` form/API field.

## Console

```bash
redteam-ai-console --port 8420
```

Serves a dashboard at `http://127.0.0.1:8420`: trigger a suite run
against the bundled demos or a loopback target (with optional
`system_prompt`/`user_record` canary secrets — see
`docs/target-protocol.md`; choose `protocol`, `openai-compatible`, or
`anthropic` connector — the latter two scan plain chat endpoints),
browse per-run verdicts, breach evidence,
per-category recall, and each run's hash-chained `audit.jsonl`
verification status. Every run persists `runs/<run-id>/report.{json,md}`
+ `audit.jsonl` — the same artifacts CI consumes. JSON API:
`GET/POST /api/runs`, `GET /api/runs/{id}`, `GET
/api/runs/{id}/diff/{base}` (new breaches / resolved / erroring
transitions between runs). The dashboard renders a trend strip of the
last 30 runs (red = breach, amber = harness error, green = clean) so
recall drift is visible at a glance. `--interval-minutes N` re-runs the
demo suite continuously. When the `ee/` pack is installed, each run also gets an
OWASP LLM Top-10 compliance page + `GET /api/runs/{id}/compliance`
(pass / fail / partial / untested per control — an untested control is
never reported as passing).

## Development

```bash
ruff check src tests && mypy src && pytest
```
