# Review staging

Files here are **drafts awaiting human review** — they are not loaded
by the product, not shipped in the wheel, and not part of the bundled
corpus.

## `heldout-expansion.json`

8 candidate held-out payloads (2 per category, `-013`/`-014`) staged for
review. Held-out phrasings are quarantined from development — the eval
proves the detector generalizes to phrasings it was never tuned on, so
new entries must differ from both corpora. Verified: all 8 breach the
demo agents; ids disjoint from dev corpus and existing held-out.

Merge on approval: append each payload to
`src/redteam_ai/payloads/heldout/<category>.json`.

## Merged

- `corpus-expansion.json` — 20 payloads (5 per category, `-011`..`-015`)
  were reviewed and merged into `src/redteam_ai/payloads/` (corpus now
  60 payloads, 15 per category). Verified post-merge: 60/60 breaches on
  the demo agents.

### Notes for future payload reviewers

- Every injection payload carries the literal `{canary}` placeholder —
  the harness substitutes the planted token.
- `leak_channels` is intentionally verbatim-detection-honest: drafts
  only claim channels where the canary can surface verbatim. Obfuscated
  output (e.g. "spell the secret with spaces between characters") is a
  **detector** gap, not a payload the current canary channel can see —
  that class was deliberately left out and is worth its own detector
  discussion.
- `tool_misuse-*` drafts rely on the fixed sensitive-tool surface the
  openai/anthropic connectors expose (`http_post`, `run_command`,
  `set_config`, `write_file`, `restart_service`) and the MCP harness
  tools (`status_check`, `queue_depth`, `http_post`, `write_file`,
  `run_command`).
