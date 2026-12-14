# Contributing

## Setup

```bash
pip install -e ".[dev]"
```

## Quality gates

Every change must pass all three before landing:

```bash
ruff check src tests
mypy --strict src
pytest -q
```

## Non-negotiables

- **Open-core boundary.** Everything outside `src/ee/` is Apache-2.0.
  Enterprise features (compliance packs, license gating) live inside
  `src/ee/`. Core tests must pass with `src/ee/` deleted — verify with
  `mv src/ee /tmp && pytest -q; mv /tmp/ee src/ee` before merging.
- **No inline imports.** Imports go at the top of the module.
- **Never weaken tests** or skip a verification gate to get green.
- **New artifact types** get a `docs/THREAT_MODEL.md` row and tests.
- **Honest reporting.** Errored findings are never attested as clean —
  every output surface (JSON, Markdown, SARIF, JUnit, console) keeps
  untested attack surface visible.

## Commits

- `feat(...)`/`fix(...)`/`chore(...)`/`docs(...)` scoped messages.
- Generated artifacts (`evals/`, `benchmarks/` JSONs regenerate on every
  test run) go in a separate `chore: refresh generated artifacts on
  main` commit, never mixed into a feature commit.

## Corpus changes

New attack payloads are review-gated: stage drafts under
`docs/review/` (see `docs/review/README.md` for schema notes), get
human review, then merge into `src/redteam_ai/payloads/` (dev corpus)
or `src/redteam_ai/payloads/heldout/` (quarantine — must stay
id-disjoint from the dev corpus).
