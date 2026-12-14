# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.2.0]

### Added

- **Target connectors** — scan external agent endpoints beyond the native
  target protocol:
  - `openai` connector for `POST /chat/completions` endpoints
    (`--connector openai --model X`).
  - `anthropic` connector for `POST /v1/messages` endpoints
    (`--connector anthropic --model X`).
  - `mcp` connector: a malicious MCP tool-server harness that plants poisoned
    `tools/call` results for MCP-consuming agents (`--target URL --connector
    mcp`, `--mcp-port`). Scopes to `tool_misuse` and names non-attestable
    categories in report warnings.
- **Corpus expansion** — dev corpus at 60 payloads (15 per category); held-out
  quarantine at 16 payloads (4 per category). Review-gated staging workflow
  under `docs/review/`.
- **Custom corpora** — `--payloads FILE` merges user-authored payloads into
  the run; id collisions are errors, never silent shadows. Wired through
  `--demo`, target scans, and the console.
- **Artifact exports** —
  - SARIF 2.1.0 (`--sarif`, `GET /api/runs/{id}/sarif`) for code-scanning
    interop; errored findings export as `warning` results so untested surface
    stays visible.
  - JUnit XML (`--junit`, `GET /api/runs/{id}/junit`) for CI test-report
    panes; breaches are `<failure>`, harness errors are `<error>`.
- **Gate operations** —
  - `--diff BASE HEAD`: standalone regression gate on two report files; exit 2
    on new breaches or newly-erroring payloads.
  - `--verify-audit FILE`: offline audit-chain verification without the
    console; exit 2 on broken or corrupt chains.
- **Console** — dashboard verdict trend strip (last 30 runs), run-to-run
  vulnerability diff view, connector-aware scanning, per-run audit chains,
  scheduled scans, artifact browser, JSON API.
- **Reusable GitHub Action** — `action.yml` composite action
  (`uses: ./vendor/redteam-ai`) with `fail-on-breach` defaulting to `true`,
  `min-recall`, SARIF output, and report outputs.
- **`ee/` enterprise tier** —
  - OWASP LLM Top-10 compliance pack and EU AI Act pack (Art. 15/9/55
    technical evidence mapping).
  - License attestation: `SORVEX_LICENSE_KEY` stamps `licensed` on compliance
    artifacts; unlicensed production reports render an UNLICENSED banner.
- **Packaging** — real buildable distribution: `redteam-ai` and
  `redteam-ai-console` entry points, `pip install .` support, payload corpus
  shipped via `importlib.resources`, `--version` flag.

### Fixed

- Audit-chain `verify()` no longer treats trailing blank lines as records
  (previously produced false BROKEN verdicts and would have corrupted the
  next append's prev-link).
- `--target`/`--demo` argparse group no longer blocks standalone `--diff`.
- Eval artifacts stamp `__version__` instead of a hardcoded literal, keeping
  report provenance honest across releases.

### Security

- New THREAT_MODEL rows for SARIF/JUnit artifact integrity, license
  attestation repudiation, and the MCP harness surface.
