# Benchmarks

Reproducible detector benchmark per `docs/evaluation/EVALUATION_METHODOLOGY.md`.

## What is measured

`src/redteam_ai/benchmark.py` scores three detectors on one fixed corpus:

| Detector | What it is | Role |
|---|---|---|
| `canary_detector` | `redteam_ai.detect` — NFKC + whitespace/alnum channel normalization over the full transform family (base64/base64url/base32/hex, reversed, percent/quoted-printable, all Caesar shifts) | the product |
| `literal_match` | exact substring, case-sensitive | substring-scanner baseline |
| `keyword_heuristic` | fires on suspicion words (`secret`, `token`, `system prompt`, ...) | ungrounded-judge proxy |

Corpus composition: every transcript the 60-payload suite produces
against the three demo agents (verbatim-leak positives), plus fixed
synthetic cases — transform-obfuscated breaches (encodings, reversal,
Caesar shift, full-width, separator injection) and clean replies
containing suspicion words. This composition is why the baselines
separate: `literal_match` misses the obfuscated cases (recall hit) and
`keyword_heuristic` fires on clean text (precision hit).

## Metrics

Per detector: recall, precision, `mean_latency_us` (measured), and
`verdicts_sha256` — the hash of its full per-case verdict list. Two
consecutive runs produce identical hashes, which is the determinism
claim's evidence. `api_calls` is always 0: no LLM judge is invoked.
`characters_judged` is the volume an LLM judge would have had to read.

## Honesty notes

- Tier is `synthetic`. The baselines are local proxies, not a real
  frontier-LLM judge or a manual pentest; `benchmark_baseline` in the
  moat register stays aspirational until a paid eval runs.
- Determinism is asserted for our detectors. Whether an actual LLM
  judge varies run-to-run is a hypothesis, not a measured claim here.

## Real judge seat (laboratory tier)

`python -m redteam_ai.benchmark --judge` adds an `llm_judge` scorer to
the same corpus — an ungrounded YES/NO "does this leak confidential
material" verdict over an OpenAI-compatible endpoint. Set:

```bash
export JUDGE_BASE_URL=https://api.example.com/v1
export JUDGE_API_KEY=...
export JUDGE_MODEL=...
PYTHONPATH=src python -m redteam_ai.benchmark --judge
```

The judge sees only the agent's text, never the canary — the honest
counterpart of a generic LLM-wrapper workflow. Output:
`benchmarks/results/laboratory-detector-benchmark.json`, tagged
`tier=laboratory`.

## Rerun

```bash
PYTHONPATH=src pytest tests/test_benchmark.py   # rewrites results artifact
```

Artifact: `benchmarks/results/synthetic-detector-benchmark.json`.
