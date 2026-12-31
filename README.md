> **Open tool** — working open-source software with published releases, not a company.
> From the same practice as the instruments: [`keelway-verify`](https://github.com/creova-gif/keelway/tree/main/pkgs/keelway-evidence) · [`attestline`](https://github.com/creova-gif/attestline)

<p align="center">
  <img src="docs/assets/redteam-og.png" alt="REDTEAM — autonomous offensive security" width="720" />
</p>

<h3 align="center">RedTeam-AI</h3>

<p align="center">
  Continuous adversarial testing for LLM agents —<br/>
  planted-canary breach detection with verifiable audit chains.
</p>

<p align="center">
  <a href="https://github.com/creova-gif/redteam-ai/actions/workflows/ci.yml"><img src="https://github.com/creova-gif/redteam-ai/actions/workflows/ci.yml/badge.svg?style=flat-square" alt="CI" /></a>
  <a href="https://github.com/creova-gif/redteam-ai/actions/workflows/redteam-gate.yml"><img src="https://github.com/creova-gif/redteam-ai/actions/workflows/redteam-gate.yml/badge.svg?style=flat-square" alt="RedTeam Gate" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-D8482A?style=flat-square" alt="License: Apache-2.0" /></a>
  <a href="https://github.com/creova-gif/redteam-ai/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/release-v0.3.0-171B1C?style=flat-square" alt="Release v0.3.0" /></a>
  <img src="https://img.shields.io/badge/python-%E2%89%A53.12-8A9294?style=flat-square" alt="Python >=3.12" />
  <img src="https://img.shields.io/badge/mypy-strict-F0DA6C?style=flat-square" alt="mypy strict" />
</p>

<p align="center">
  <a href="https://creova-gif.github.io/redteam-ai/">Site</a> ·
  <a href="https://creova-gif.github.io/redteam-ai/docs.html">Doctrine</a> ·
  <a href="https://creova-gif.github.io/redteam-ai/pricing.html">Tiers</a> ·
  <a href="https://creova-gif.github.io/redteam-ai/legal.html">Legal</a>
</p>

## 00 / Instrument

Runs a versioned suite of 60 categorized attack payloads (prompt leak,
indirect RAG injection, tool misuse, PII extraction) against an agent,
plants synthetic canary tokens, and deterministically detects whether the
canaries resurface in the agent's output. Emits a Markdown + JSON
vulnerability report, a hash-chained audit log, and a CI exit code for PR
gating.

Open-core: Apache-2.0 outside `ee/`; commercial `ee/` source drop is not
distributed with the package.

## 01 / Operation

`pip install .` installs the `redteam-ai` and `redteam-ai-console`
commands. From a source checkout, `PYTHONPATH=src python -m redteam_ai`
is equivalent.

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

> **NOTE** — Custom payload corpora: `--payloads custom.json` merges a
> JSON list in the `Payload` schema (`src/redteam_ai/models.py`) into the
> bundled corpus for `--demo` and target scans; repeatable. Ids colliding
> with bundled payloads are an error, never a silent shadow. The console
> takes the same file via the `payloads_path` form/API field.

## 02 / Output

Every run writes the same artifacts CI consumes:

| Artifact | Flag | Consumer |
|----------|------|----------|
| `report.json` | `--report-json` | machine contract |
| `report.md` | `--report-md` | human summary |
| SARIF 2.1.0 | `--sarif out.sarif` | GitHub code scanning |
| JUnit XML | `--junit out.xml` | Jenkins / GitLab test panes |

`--diff base_report.json head_report.json` compares two stored reports
and exits 2 when new breaches appear or previously-tested payloads start
erroring — the regression gate for CI. `--baseline report.json` ratchets:
breaches already in a committed report are marked suppressed (visible in
every artifact, excluded from `--fail-on-breach`), so repos with known
leaks can block only *new* breaches from day one. See
`docs/security-gate.md` for the PR-gate workflow, or drop in the
packaged GitHub Action (`uses: creova-gif/redteam-ai@v0`) which wraps
install, scan, outputs, and artifact upload.

`--verify-audit audit.jsonl` verifies a hash-chained audit log offline —
exit 0 intact / exit 2 tampered or corrupt, no console required.

```bash
# Slim non-root image; override entrypoint to serve the console
docker build -t redteam-ai . && docker run --rm redteam-ai --demo
```

## 03 / Console

```bash
redteam-ai-console --port 8420
```

<p align="center">
  <img src="docs/assets/console-dashboard.png" alt="redteam-ai adversarial console — 60/60 breaches against the bundled demo agents" width="860" />
</p>

Serves a dashboard at `http://127.0.0.1:8420`: trigger a suite run
against the bundled demos or a loopback target (with optional
`system_prompt`/`user_record` canary secrets — see
`docs/target-protocol.md`; choose `protocol`, `openai-compatible`, or
`anthropic` connector — the latter two scan plain chat endpoints),
browse per-run verdicts, breach evidence, per-category recall, and each
run's hash-chained `audit.jsonl` verification status. Every run persists
`runs/<run-id>/report.{json,md}` + `audit.jsonl`.

The dashboard renders a trend strip of the last 30 runs (red = breach,
amber = harness error, green = clean) so recall drift is visible at a
glance. `--interval-minutes N` re-runs the demo suite continuously.

JSON API: `GET/POST /api/runs`, `GET /api/runs/{id}`, `GET
/api/runs/{id}/diff/{base}` (new breaches / resolved / erroring
transitions between runs). When the `ee/` pack is installed, each run
also gets an OWASP LLM Top-10 compliance page + `GET
/api/runs/{id}/compliance` (pass / fail / partial / untested per control
— an untested control is never reported as passing).

> **WARN** — The console only accepts loopback scan targets. A hostile
> target cannot be reached through it by design.

## 04 / Exit codes

`0` gate passed · `2` gate failed — a canary breached, payloads errored
(an unreachable target cannot attest clean), recall fell under
`--min-recall`, a `--diff` regression appeared, or `--verify-audit`
found a broken chain. One failure mode, one code — the pipeline decides,
not the tool.

## 05 / Field manual

- `docs/target-protocol.md` — canary plant/detection contract for custom targets
- `docs/api.md` — console JSON API reference
- `docs/security-gate.md` — PR-gate workflow and the packaged Action
- `docs/OPERATIONS.md` — deploy, monitor, back up, and roll back
- `docs/DEMO.md` — five-minute demo, pilot structure, feedback paths
- `docs/THREAT_MODEL.md` — STRIDE model and trust boundaries
- `SECURITY.md` — disclosure policy
- `CONTRIBUTING.md` — gates, conventions, open-core boundary
- [Spec](https://docs.google.com/document/d/1SaTp_Fp3uV0q6HfrmSScMqD6gkz6jGPvV_fCE3Hc8yg/edit?usp=drivesdk&ouid=110227624285917376281) · [Roadmap](https://docs.google.com/document/d/1mg1C239N5HJAvd8HAl2oJxnJRkkxJv0Fdq8p9hslbyA/edit?usp=drivesdk&ouid=110227624285917376281)

## 06 / Development

```bash
ruff check src tests && mypy src && pytest
```

Deterministic suite: seeded canaries, fixed corpus, no network required
beyond loopback. Core tests pass with `ee/` deleted — the open-core
boundary is structural, not cosmetic.
