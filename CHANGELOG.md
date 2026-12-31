# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- `httpx2` added to dependencies so Starlette's `TestClient` no longer
  emits a deprecation warning in `--demo`/benchmark output.
- `publish.yml` tag glob narrowed to `vX.Y.Z` so moving the `v0` major
  tag no longer fires a redundant publish run.

## [0.3.0] - 2026-12-31

### Added

- **Transform-family canary detection** — `detect()` scans two normalized
  channels (NFKC + whitespace-collapse, NFKC + alnum-squeeze) against the
  full variant table per canary: base64, base64url, base32, hex,
  reversed, percent- and quoted-printable-escaped, all 25 Caesar shifts,
  full-width homoglyphs, separator injection. A target that exfiltrates a
  planted canary *transformed* no longer gets a clean verdict.
- **Corpus provenance** — `RunReport.payloads_sha256` stamps the
  canonical corpus fingerprint (`corpus_sha256()`) on every report, the
  markdown summary, the audit `run` record, and the console run page.
  Two different payload corpora can no longer produce indistinguishable
  reports; pre-provenance artifacts still validate.
- **Report↔chain binding** — `verdict` audit records carry
  `report_sha256` (hash of the exact bytes written) + `tool_version`;
  `--verify-audit audit.jsonl report.json` exits 2 when the report is
  not the attested artifact.
- **Evidence redaction** — `Breach.matched` records the transform name
  (`literal`, `base64`, `caesar-7`, …) instead of the raw token, and
  excerpts mask every contiguous variant as `‹canary:name›`. A real
  credential exfiltrating under `--secret` no longer lands in
  `report.json`, SARIF, JUnit, or audit artifacts.
- **Baseline ratcheting** — `--baseline report.json` marks matching
  breaches `(payload_id, channel)` as suppressed across every artifact
  (`Finding.suppressed`, `RunReport.baseline_sha256` + count, SARIF
  `suppressions`, JUnit `<skipped>`, console badges). Repos with known
  leaks can adopt `--fail-on-breach` and gate only on *new* breaches;
  cross-corpus baselines warn instead of silently mis-suppressing.
- **Corpus-aware diffs** — `RunDiff.corpus_mismatch`; CLI `--diff` and
  the console diff page surface a warning when the two reports were
  produced by different corpora.
- **Marketing site** (`site/`) — kit-faithful home, pricing (open-core
  tiers), and doctrine/docs pages on the shared `site.css` token sheet;
  OG card + `og:`/`twitter:` meta on every page; legal page (privacy,
  terms, authorized-testing rules).
- **Console redesign** — Paper-kit instrument panel: yellow accent for
  brand/active states, red demoted to breach/error, tiered severity
  colors, designed empty state, responsive breakpoints (768/480), status
  footer.
- **`docs/OPERATIONS.md`** — deploy/verify/rollback runbook: env vars,
  runs/ persistence, monitoring via exit codes + `--verify-audit`,
  backup, rollback, failure-mode table.
- **Design system** — `DESIGN.md` token table, deliberate-exception
  list, and voice doctrine; impeccable/unslop agent skills vendored.
- **Styled console error states** — every HTML 400/404 renders the kit
  error page (ERR code, mark, call-sign copy, return link) instead of
  bare markup; JSON API errors unchanged.
- **Partner readiness docs** — `docs/DEMO.md` (five-minute demo, pilot
  structure, feedback paths), `docs/READINESS.md` (gate-by-gate status
  with evidence), Enterprise pack enablement in `docs/OPERATIONS.md`.
- **Action dogfooding** — `dogfood-action` CI job exercises the packaged
  composite action (`uses: ./`) so the published `@v0` path is verified
  on every change.
- **PyPI publish workflow** — `publish.yml` builds and publishes the
  Apache-2.0 wheel on `v*` tags via OIDC trusted publishing.

### Changed

- **Rebrand to Creova** — `SORVEX_LICENSE_KEY` → `REDTEAM_LICENSE_KEY`
  (`rt_ent_*` key prefix); license, author, and product docs now read
  Creova. Prior `svx_ent_*` keys are no longer accepted.

- Eval and benchmark artifacts regenerated with real corpus digests,
  masked evidence, and suppressed fields.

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
  - License attestation: `REDTEAM_LICENSE_KEY` stamps `licensed` on compliance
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
