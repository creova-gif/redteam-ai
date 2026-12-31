# Release Readiness — v0.2.0 line

Gate-by-gate status against the enterprise readiness bar. Every claim
below is backed by a runnable command, a merged PR, or a live URL.
Nothing is marked complete on assumption.

## Gate A — Product: PASS

| Claim | Evidence |
|-------|----------|
| Core value prop works | `pip install . && redteam-ai --demo` → `60/60 breaches (recall 1.00)`, exit 0/2 contract verified in a clean Python 3.12 venv |
| Primary journeys real | CLI scan → report.{json,md} → SARIF/JUnit → `--diff`/`--baseline`/`--verify-audit` gates; console run → diff → trend → compliance |
| No mock-critical paths | Detection is deterministic canary resurfacing over 60 shipped payloads; demo targets are real in-process agents, not stubs |
| Connectors real | `protocol`, `openai-compatible`, `anthropic`, `mcp` — each with dedicated tests |

## Gate B — Design: PASS

| Claim | Evidence |
|-------|----------|
| Paper kit implemented | All 7 artboards shipped: tokens, marketing (`a2`), console (`a3`), pricing (`a8I`), docs (`a8J`), product screens (`a8K`), collateral (`a8L`) |
| Interaction states | Empty state (kit FLOW-03), styled ERR 400/404 pages, severity tiers, verified-badge chain states |
| Responsive | Kit breakpoints 768px + 480px verified by screenshot at all three widths (real 360px via iframe — headless Chrome clamps to ~500px) |
| Design debt documented | `DESIGN.md` lists the deliberate detector exceptions (Inter body, bone paper, tracked-caps labels) |

## Gate C — Engineering: PASS

| Claim | Evidence |
|-------|----------|
| Tests | 231 pytest tests green; ruff clean; `mypy --strict` over 37 source files |
| CI | `test` + `security-gate` required on every PR (`enforce_admins`); squash-only, all work through PRs |
| Security posture | `docs/THREAT_MODEL.md` STRIDE table incl. forged-baseline row; loopback-only console; canary masking; `SECURITY.md` disclosure policy |
| Open-core boundary | Core tests pass with `ee/` deleted — structural, not cosmetic |

## Gate D — Operations: PASS

| Claim | Evidence |
|-------|----------|
| Deployment verified | `pip install .` → `redteam-ai --demo` in a clean venv; Dockerfile is non-root, Apache-only wheel |
| Ops runbook | `docs/OPERATIONS.md` — deploy, config, persistence, monitoring, backup, rollback |
| Public deploy live | GitHub Pages workflow green; verified 200s on `/`, `/pricing.html`, `/docs.html`, `/legal.html`, `robots.txt`, `sitemap.xml`, `redteam-og.png` at `https://creova-gif.github.io/redteam-ai/` |
| Audit integrity | `--verify-audit` offline chain verification, exit 0 intact / 2 tampered |

## Gate E — Commercial readiness: PASS (with honest scope)

| Claim | Evidence |
|-------|----------|
| Marketing site | 4 live pages (home, doctrine, tiers, legal) + OG card, sitemap, robots |
| Legal surface | `site/legal.html` — privacy, terms, authorized-testing-only — critical for an offensive tool |
| Onboarding | README quickstart, `docs/DEMO.md` five-minute demo + console tour |
| Demo/pilot workflow | `docs/DEMO.md` — early adopter profile, scoped pilot phases with written-authorization rule, feedback paths |
| Feedback collection | `bug_report` / `feature_request` issue templates, `SECURITY.md` private channel |

## External blockers (not shippable from the repo)

| Blocker | State | Unblocks |
|---------|-------|----------|
| PyPI publish | Name unclaimed; docs install via `git+` tag URL | `pip install redteam-ai` |
| `JUDGE_*` env credentials | Harness exists, unpriced | Priced eval vs LLM-judge baseline in `benchmarks/` |
| Pilot corpus | Needs real customer payloads | Corpus expansion beyond the shipped 60 |
| Operator sign-off | Business decision | Tagging v0.3.0 / announcing |

## Honest limits

- The console is a single-operator loopback tool. There is no hosted
  tier, no accounts, no multi-tenancy — and the site says so.
- `ee/` packs are source-available only to design partners; the OSS
  package does not ship them.
- The detector advisories left standing (bone paper, Inter body,
  tracked-caps labels) are deliberate kit decisions, not defects.
