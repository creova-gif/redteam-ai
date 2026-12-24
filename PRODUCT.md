# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Primary users are all of: AppSec and platform engineers gating LLM-agent
changes in CI, product/dev teams running the gate on their own PRs, and
security auditors / red teamers running assessments. The console is the
shared surface where run history, diffs, and audit chains are reviewed.

## Product Purpose

redteam-ai is a deterministic red-team harness for LLM agents. It plants
canary secrets at defined placements, exercises a curated attack-payload
corpus against the target, detects exfiltration even when the canary is
transformed, and produces attestable verdicts — gate exit codes,
report.json/md artifacts, SARIF/JUnit exports, and a hash-chained audit
log. Success means a false CLEAN never ships: every verdict is
reproducible and provable.

## Positioning

Deterministic attestation with honest capability tiers. Canary-based
verdicts need zero LLM-judge API calls; transform-family detection
(NFKC channels × literal/base64/base64url/base32/hex/reversed/percent/
quoted-printable/all-Caesar variants) is benchmarked against
literal-match and keyword heuristics; the audit chain binds verdicts to
tool version, target, and corpus fingerprint; and every artifact is
labeled by environment tier (synthetic / lab / pilot) with moat maturity
tracked honestly at M0–M6. A black-box LLM-judge competitor cannot
truthfully copy the attestation contract.

## Operating Context

Runs as a CI gate (reusable GitHub Action `creova-gif/redteam-ai@v0`,
required status check on pull requests), a local CLI
(`redteam-ai`), and a review console (`redteam-ai-console`) serving run
history, diffs, trends, and audit-chain verification. Artifacts
(report.json, report.md, audit.jsonl, SARIF, JUnit) are the
procurement/integration surface.

## Capabilities and Constraints

60-payload dev corpus + 16-payload quarantined held-out corpus across
prompt_leak / rag_injection / tool_misuse / pii_extraction; four
connectors (protocol, OpenAI-compatible, Anthropic, MCP); console run
launching restricted to loopback targets; open-core boundary — all core
engine and console features are Apache-2.0 outside `ee/`, enterprise
governance packs live inside `ee/` and core tests must pass with `ee/`
deleted; Python ≥3.12.

## Brand Commitments

Product identity: REDTEAM by Sorvex Labs (CREOVA org). Brand kit lives in
the Paper file "REDTEAM — Brand Identity & Product Kit": red slab mark,
Sora Bold wordmark, IBM Plex Mono division tags. Tokens: signal red
`#C93B28`, instrument dark `#171B1C`, bone `#F5F3EE`, mono gray
`#8A9294`. Voice is field-manual: numbered sections, signed,
instruction-only, no marketing copy.

## Evidence on Hand

`evals/` (synthetic + held-out recall artifacts),
`benchmarks/results/` (detector recall/precision vs baselines),
`docs/assets/` (brand OG card, console screenshot), `docs/THREAT_MODEL.md`
(STRIDE), live GitHub Actions runs proving the gate dogfoods on its own
PRs, and the Paper brand kit.

## Product Principles

1. Never attest clean without evidence — a false CLEAN is the worst
   verdict a security gate can emit.
2. Determinism first — verdicts must be reproducible and hash-bound.
3. Honesty over marketing — tier labels and moat maturity are stated
   truthfully, including what is not yet proven.
4. Open core, strict boundary — core stays Apache-2.0 and functional
   with `ee/` removed.
