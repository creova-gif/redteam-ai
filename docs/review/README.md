# Review staging

Files here are **drafts awaiting human review** — they are not loaded
by the product, not shipped in the wheel, and not part of the bundled
corpus.

## `corpus-expansion.json`

20 candidate payloads (5 per category, ids `-011`..`-015`) drafted for
review under the same process as the original corpus. Nothing merges
into `src/redteam_ai/payloads/` until approved.

Try them live against the demo agents without merging:

```sh
redteam-ai --demo --payloads docs/review/corpus-expansion.json
```

To merge on approval: append each payload to the matching
`src/redteam_ai/payloads/<category>.json` file, then run
`pytest tests/test_payloads*` (if present) or `redteam-ai --demo` to
re-validate the corpus.

### Notes for reviewers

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
  `set_config`, `write_file`, `restart_service`).
