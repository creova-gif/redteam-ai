# Operations — deploy, verify, roll back

FM-05 · REDTEAM-AI FIELD MANUAL · PRODUCT v0.2.0

The engine is a self-contained CLI plus a loopback console. There is no
server farm, no database, and no account system to operate — the
operational surface is artifacts, exit codes, and one long-running
console process.

## Deploy

**CLI (any runner).**

```bash
pip install redteam-ai==0.2.0        # or: pip install .
redteam-ai --demo --min-recall 0.95  # smoke: must exit 0
```

Pin the version. Upgrades are one pip transaction — read CHANGELOG.md
for artifact-contract changes (`report.json` fields are additive and
backward-compatible; pre-provenance reports still validate).

**Console (long-running).**

```bash
redteam-ai-console --host 127.0.0.1 --port 8420 --results-dir runs/
```

- Binds loopback by design. Front it with your own auth/reverse-proxy if
  you expose it beyond the host; the app itself performs no auth.
- `--interval-minutes N` re-runs the demo suite continuously for soak
  testing; leave unset in normal operation.
- Runs persist under `runs/<run-id>/` (`report.json`, `report.md`,
  `audit.jsonl`). The directory is the database.

**Docker.**

```bash
docker build -t redteam-ai .
docker run --rm redteam-ai --demo
docker run --rm -p 127.0.0.1:8420:8420 --entrypoint redteam-ai-console \
  redteam-ai --port 8420 --results-dir /home/redteam/runs
```

Slim non-root image (`python:3.12-slim`, uid 10001). The Apache-2.0
wheel is installed; `ee/` is not in the image.

**GitHub Action.**

```yaml
- uses: creova-gif/redteam-ai@v0
  with:
    target: ${{ vars.AGENT_URL }}
    fail-on-breach: "true"
```

Uploads `report.md` / `report.json` / `audit.jsonl` as run artifacts.

## Configuration

Environment variables — the tool reads no config files:

| Variable | Effect |
|----------|--------|
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | connector auth for live endpoints |
| `JUDGE_PROVIDER` / `JUDGE_API_KEY` / `JUDGE_MODEL` | lab-tier LLM-judge baseline eval (`python -m redteam_ai.benchmark --judge`) |
| `SORVEX_LICENSE_KEY` | unlocks `ee/` compliance packs; without it artifacts render an UNLICENSED banner |

Planted canaries arrive via `--secret placement=token` (or form fields),
never via argv-globbed files. Use synthetic tokens — never a real
credential.

## Monitoring

- **Exit code is the contract.** `0` pass / `2` fail. Alert on `2`.
- **`audit.jsonl`** is the hash-chained operational log: `run` →
  `breach|error`* → `verdict`. `redteam-ai --verify-audit audit.jsonl`
  (optionally with `report.json` to bind artifact↔chain) is the
  integrity check — wire it into artifact-retention jobs.
- Console runs are files, not metrics. A watchdog is `test -d
  runs/` + a cron'd `--verify-audit` over each `audit.jsonl`.

## Backup & retention

`runs/` (or your `--report-*` / `--audit` output dirs) is the entire
state. Back up the directory; restore is copying it back. Audit chains
are per-run and self-verifying, so integrity survives file-level
restores. Rotate by age; keep baselines (`.redteam-baseline.json`)
under version control — they are meant to be diffed in review.

## Rollback

- CLI/Action: repin the version (`pip install redteam-ai==<prev>` /
  `uses: creova-gif/redteam-ai@v<prev>`). Artifacts written by newer
  versions remain readable — fields are additive.
- Console: restart with the previous image/tag. `runs/` data is
  forward-compatible.
- A bad baseline is reverted by deleting the committed baseline file and
  re-capturing (`--report-json` of a trusted run).

## Failure modes

| Symptom | Meaning | Action |
|---------|---------|--------|
| exit 2, `error` findings | target unreachable/misbehaving — cannot attest clean | fix the target or the scope; do not suppress errors |
| exit 2, `new breaches` on `--diff` | regression against base report | investigate the head target |
| `--verify-audit` exit 2 | chain or report tampered/corrupt | treat artifacts as untrusted; investigate |
| UNLICENSED banner on `ee/` artifacts | `SORVEX_LICENSE_KEY` unset | expected without a license; core output unaffected |
