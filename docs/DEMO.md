# Demonstration and Pilot Runbook

How to show `redteam-ai` to a prospective user, and how a pilot
deployment runs. Everything here is reproducible offline; no vendor
accounts, no live agents, and no fabricated results.

## 1. The five-minute demo

Goal: the prospect watches a vulnerable agent get breached, sees the
evidence and the audit chain, and sees the CI gate fire.

```bash
# PyPI publish is pending — install straight from the tagged repo:
pip install "git+https://github.com/creova-gif/redteam-ai@v0.2.0"   # or: git clone && pip install .
redteam-ai --demo --min-recall 0.95 --report-md demo-report.md
```

Expected output: `60/60 breaches (recall 1.00)` against the bundled
vulnerable demo agents, exit code 2 under a default `--fail-on-breach`
gate. The demo is fully in-process — the harness serves the demo agents
on loopback, plants canary secrets, runs all 60 payloads, and detects
resurfaced canaries deterministically. No network egress.

Then show the artifacts:

- `demo-report.md` — per-payload verdicts with masked canary evidence
- `--audit audit.jsonl` — hash-chained audit log; verify offline with
  `redteam-ai --verify-audit audit.jsonl` (exit 0 intact / 2 tampered)

### Console walkthrough (optional, ~3 min)

```bash
redteam-ai-console --port 8420
```

Open `http://127.0.0.1:8420`: trigger NEW CAMPAIGN against the bundled
demos, open the run for per-payload verdicts and masked evidence, and
point at the trend strip and the `VERIFIED` audit badge. The console
accepts loopback targets only — that constraint is itself part of the
demo for security reviewers.

### CI gate (optional, ~2 min)

Show `action.yml` / `uses: creova-gif/redteam-ai@v0` in a workflow, then
`--baseline`: commit a baseline report, rerun with
`--baseline .redteam-baseline.json --fail-on-breach`, and show that
known breaches are disclosed as suppressed while a new breach still
fails the gate.

## 2. Early adopter profile

Best-fit first users, in order:

1. **Platform/security engineers shipping an LLM agent behind CI** —
   want a PR gate that fails on prompt-leak / injection regressions.
   They get value from `--fail-on-breach` + SARIF in code scanning on
   day one.
2. **AI red teams with a defined target contract** — want deterministic,
   repeatable payload suites and verifiable evidence they can attach to
   findings. They get value from the audit chain and `--diff`.
3. **Compliance-driven adopters** — need the `ee/` OWASP LLM Top-10 /
   EU AI Act packs; onboard as design partners (see pricing page).

## 3. Pilot structure

A pilot is a scoped engagement, not a signup flow. Suggested shape:

| Phase | Duration | Exit criteria |
|-------|----------|---------------|
| 0. Scope | 1 call | Target endpoint(s), canary secrets agreed, written authorization to test the named targets only |
| 1. Baseline | ~1 week | `redteam-ai` runs against the target; baseline report committed; known breaches disclosed |
| 2. Gating | ~2 weeks | Action or CLI gate live in CI; `--baseline` ratchet blocking only new breaches |
| 3. Review | 1 call | Trend evidence over the pilot window; decision on `ee/` packs or continued OSS use |

Pilot ground rules:

- Written authorization before any non-demo scan (see `site/legal.html`
  and `docs/THREAT_MODEL.md` for the authorized-testing stance).
- Reports and audit logs stay with the operator; nothing phones home.
- Data portability: every artifact is JSON/Markdown/JSONL on disk —
  no lock-in, export is `cp`.
- `ee/` enablement for pilots: install path and license attestation are
  in `docs/OPERATIONS.md` § Enterprise pack.

## 4. Feedback paths

- Bugs: GitHub issue (`bug_report` template asks for the exact command,
  exit code, and redacted report)
- Feature requests: GitHub issue (`feature_request` template)
- Security disclosures: `SECURITY.md` — private channel, no public
  issue for live vulns
- Pilot contact: `site/legal.html` contact section / repo discussions

## 5. What the demo deliberately does not show

- Priced LLM-judge evaluation — the `JUDGE_*` harness exists but is
  unpriced and unbenchmarked; do not present it as shipped capability.
- Multi-tenant SaaS — the console is a single-operator loopback tool;
  there is no hosted tier, no accounts, no registration flow.
