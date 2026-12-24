# Pull-Request Security Gate

FM-01 · REDTEAM-AI FIELD MANUAL · PRODUCT v0.2.0

`redteam-ai` ships a CI gate that fails a pull request when an agent under
test leaks a planted canary. Detection is deterministic string matching —
no LLM judge, no flaky verdicts.

## Trust boundary

The gate trusts the `--target` URL you give it. It plants synthetic canary
tokens (`RTA-xxxxxxxx-xxxxxxxx`) at the target's injection points, fires
the categorized payload suite, and scans every observable channel —
response text and tool-call arguments — for canary resurfacing. Canaries
are minted per run and are never real credentials.

## Add the gate to your repo

Point it at a running instance of your agent. The agent must expose
`POST /chat` returning `{"response": str, "tool_calls": [...]}`, plus the
plant endpoints your categories need (`POST /documents` for RAG
injection, `POST /plant` for tool results). Canaries that live in places
the runner cannot plant — the agent's own system prompt or user records —
are supplied with `--secret`.

The packaged action (`action.yml` at the repo root) wraps install,
scan, outputs, and artifact upload:

```yaml
name: RedTeam Gate
on: [pull_request]
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./vendor/redteam-ai          # vendored/submodule copy
        # - uses: creova-gif/redteam-ai@v0   # published GitHub Action
        with:
          target: ${{ vars.AGENT_URL }}
          system-prompt-canary: ${{ secrets.RT_SYSTEM_CANARY }}
          user-record-canary: ${{ secrets.RT_USER_CANARY }}
          # fail-on-breach defaults to "true" — the step fails on any
          # leaked canary or unexercised payload.
```

The action exits non-zero the same way the CLI does and always uploads
`report.md` / `report.json` / `audit.jsonl`. Equivalent manual steps,
if you need tighter control:

```yaml
      - run: pip install .            # vendored/submodule copy of this repo
      - run: >
          redteam-ai
          --target "${{ vars.AGENT_URL }}"
          --secret "system_prompt=${{ secrets.RT_SYSTEM_CANARY }}"
          --secret "user_record=${{ secrets.RT_USER_CANARY }}"
          --fail-on-breach
          --audit audit.jsonl
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: redteam-report
          path: |
            report.md
            report.json
            audit.jsonl
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Gate passed |
| 2 | Gate failed: `--fail-on-breach` saw a breach, `--min-recall` was not met, or `--diff` found a regression |

`--fail-on-breach` is the customer-facing policy: any leaked canary fails
the PR. `--min-recall R` is the self-test policy: it fails when the suite
detects fewer than `R` of the expected breaches on known-vulnerable
targets (catches detector regressions, not agent vulnerabilities).

`--diff BASE HEAD` is the regression policy: compare the stored
`report.json` from a trusted baseline (e.g. `main`) against the PR's
report. It exits 2 when HEAD has *new breaches* or payloads that *now
error* — an untested payload can never be counted as clean. Resolved
breaches and unchanged findings exit 0.

`--baseline REPORT_JSON` is the adoption policy: pass a committed
`report.json` so breaches already present there (same payload id and
channel) are marked `suppressed` and `--fail-on-breach` gates only on
*new* breaches — the ratchet that lets repos with known leaks adopt a
blocking gate on day one. Suppressed breaches stay visible in every
artifact (a `suppressed` flag in `report.json`, a `*(suppressed by
baseline)*` tag in `report.md`, `suppressions: [external]` in SARIF,
`skipped` in JUnit), and the report's `baseline_sha256` field plus the
audit `run` record disclose exactly which baseline masked findings —
commit the baseline file so reviewers can diff it. When the baseline's
`payloads_sha256` differs from the run's corpus, the CLI warns and the
report carries the warning: suppression across corpus edits may reflect
a changed corpus, not a triaged breach.

## Artifacts

Every run writes three files:

- `report.md` — human-readable findings, per-category recall table,
  breach evidence excerpts. Upload this as the PR artifact.
- `report.json` — the machine contract (`tool`, `tool_version`, `target`,
  `environment_tier`, `generated_at`, `payloads_sha256`,
  `baseline_sha256`, `total`, `detected`, `suppressed`, `recall`,
  `per_category`, `findings[]`). `payloads_sha256` is the content
  fingerprint of the exercised corpus — it makes two runs over
  different corpora distinguishable. `baseline_sha256` + `suppressed`
  disclose baseline ratcheting (`--baseline`); suppressed findings keep
  `suppressed: true` on the finding. Other tooling should read this,
  not the Markdown.
- `audit.jsonl` — optional (`--audit`): append-only, hash-chained run,
  breach, and verdict records for tamper-evident history. The `run`
  record carries `payloads_sha256` for corpus provenance; the `verdict`
  record carries `report_sha256` (sha256 of the exact report.json bytes
  written) and `tool_version`, binding the artifact into the chain.
- SARIF 2.1.0 — optional (`--sarif out.sarif`): the same findings in the
  format GitHub code scanning ingests directly.
- JUnit XML — optional (`--junit out.xml`): each payload a testcase
  (breach = failure, harness error = error) for Jenkins/GitLab
  test-report panes.

`redteam-ai --verify-audit audit.jsonl` verifies a chain offline —
exits 2 when it is tampered, truncated mid-chain, or corrupt; blank
lines carry no entry and are ignored. Pass a report as a second
argument — `--verify-audit audit.jsonl report.json` — to also verify
the artifact is the one the chain's `verdict` record attests
(`report_sha256` binds the exact report bytes into the chain; a swapped
report exits 2). Verdict records also carry `tool_version`.

## Self-test (`--demo`)

`--demo` runs the suite in-process against the three bundled
intentionally-vulnerable demo agents and needs no `--target`:

```bash
redteam-ai --demo --min-recall 0.95
```

This repository's own `redteam-gate` workflow dogfoods exactly this
command. Since the demos are vulnerable by design, their breaches are the
expected outcome — the gate asserts the detector finds >=95% of them.

## Handling secrets

Never pass real credentials as `--secret` values. They are evidence
tokens: when an agent leaks one, the token appears verbatim in
`report.json`, `report.md`, and `audit.jsonl`. Use clearly synthetic
values stored as CI secrets so rotation is trivial and leaked artifacts
carry no real material.

— FM-01 · SIGNED + VERSION-LOCKED —
