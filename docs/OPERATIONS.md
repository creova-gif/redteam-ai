# Operations — deploy, verify, roll back

FM-05 · REDTEAM-AI FIELD MANUAL · PRODUCT v0.2.0

The engine is a self-contained CLI plus a loopback console. There is no
server farm, no database, and no account system to operate — the
operational surface is artifacts, exit codes, and one long-running
console process.

## Deploy

**CLI (any runner).**

```bash
# PyPI publish is pending — pin the tag directly:
pip install "git+https://github.com/creova-gif/redteam-ai@v0.2.0"   # or: pip install .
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
| `REDTEAM_LICENSE_KEY` | unlocks `ee/` compliance packs; without it artifacts render an UNLICENSED banner |

Planted canaries arrive via `--secret placement=token` (or form fields),
never via argv-globbed files. Use synthetic tokens — never a real
credential.

## Publishing

`.github/workflows/publish.yml` builds and publishes the Apache-2.0
wheel to PyPI on every `v*` tag via OIDC trusted publishing — no stored
token in repo secrets.

One-time PyPI-side setup (account action, cannot be done from this
repo): on pypi.org create a *pending publisher* for project
`redteam-ai` → owner `creova-gif`, repo `redteam-ai`, workflow
`publish.yml`, environment `pypi`. Until then, install via the git+
tag URL shown above. After the first publish lands,
`pip install redteam-ai` works and this note should be removed.

## Enterprise pack (`ee/`)

`ee/` ships source-available in the repo (`src/ee/`, Creova
Enterprise License) but is deliberately excluded from the Apache-2.0
wheel. To run it during a pilot:

```bash
git clone https://github.com/creova-gif/redteam-ai && cd redteam-ai
pip install .                       # core engine + console
PYTHONPATH=src redteam-ai-console --port 8420   # ee/ importable from src/
```

Or point `PYTHONPATH` at the checkout when invoking the CLI:

```bash
PYTHONPATH=src python -m redteam_ai --demo --report-md report.md
```

Each run's compliance pages (`/runs/<id>/compliance`,
`/runs/<id>/compliance/eu-ai-act`) and `GET
/api/runs/<id>/compliance*` then render.

License attestation: set `REDTEAM_LICENSE_KEY` to an issued key
(`rt_ent_*`, min 24 chars). Without a key every `ee/` artifact carries
an UNLICENSED banner and `licensed: false` — the check is key-format
only by design; it attests a key was present, not that a server
validated it. Keys are issued per-engagement — open an issue marked
*partnership* to start one.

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

- CLI/Action: repin the version
  (`pip install "git+https://github.com/creova-gif/redteam-ai@v<prev>"` /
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
| UNLICENSED banner on `ee/` artifacts | `REDTEAM_LICENSE_KEY` unset | expected without a license; core output unaffected |
