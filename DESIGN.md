# DESIGN.md — REDTEAM·AI design system

Source of truth: Paper.design kit "REDTEAM — Brand Identity & Product Kit"
(file `01M9S05WG795G9GTNAA7KP7P6B`, page `Pa1`). Implemented surfaces:
`site/index.html` (marketing, light) and `src/redteam_ai/console/pages.py`
(product console, dark).

## Tokens

| Token | Value | Use |
|---|---|---|
| `--ar-paper` | `#F5F3EE` | Marketing page background ("bone") |
| `--ar-ink` | `#171B1C` | Primary text / dark fills on paper |
| `--ar-accent` | `#F0DA4C` | Brand accent (yellow). CTAs, live states, mark bar |
| `--ar-gold` | `#7A6E1E` | Accent-tinted text on paper (AA-safe) |
| `--ar-ok` | `#3E7A4E` | CLEAN verdicts, nominal status |
| `--ar-warn` | `#B07A17` | Errors / errored runs |
| `--ar-err` | `#C23B2E` | BREACH verdicts and error states only |
| `--ar-dark` | `#141719` | Console page ground |
| `--ar-dark-2` | `#171B1C` | Console topbar ground |
| `--ar-on-dark` | `#EDEAE2` | Primary text on dark |
| `--ar-on-dark-2` | `#9AA0A0` | Muted text on dark |
| `--ar-line-dark` | `#2E3438` | Hairline rules on dark |
| `--ar-steel` | `#555E60` | Secondary text on paper |
| `--ar-mute` | `#666A62` | Muted text on paper (AA ≥4.5:1) |
| `--ar-rule` | `#D9D8D1` | Hairline rules on paper |

Severity ramp on console findings: `critical` → accent `#F0DA4C`,
`high` → `#D9A94C`, `medium` → `#7FA0CC`, `low` → `#9AA0A0`.
Red is never decorative: `#C23B2E` means breach or error, nothing else.

## Type

- **Sora** 700/800 — display headlines, KPI numerals; tracking −0.05em…−0.02em
- **IBM Plex Mono** 400/500 — labels, data, terminal lines; uppercase
  labels track +0.08em…+0.18em
- **Inter** 400/600 — body copy on marketing only

Functional text floor 11px; body/label runs 12px+.

## Surfaces

- **Marketing (`site/index.html`)**: bone paper, hairline rules, Sora
  display, dark "live campaign feed" terminal panel, yellow CTAs.
- **Pricing (`site/pricing.html`)**: three-tier open-core cards —
  RECON (Apache-2.0, $0), BATTALION (ee/ governance, featured ink
  border + accent flag), THEATRE (dark card) — plus capability matrix
  and field-notes FAQ.
- **Doctrine (`site/docs.html`)**: three-column docs layout — sidebar
  manual/API/operator nav, pipeline phase cards P1–P5, dark CLI block,
  rules-of-engagement callout, exit-code table, on-this-page rail.
- **Console (`pages.py`)**: instrument-panel dark, zero JavaScript,
  squared corners, hairline `#2E3438` rules, yellow interactive accent,
  status footer `ENGINE v…` + `ALL SYSTEMS NOMINAL`.
- **Logo**: two-bar mark — ink/on-dark bar + shorter accent bar.
- Shared tokens/nav/footer live in `site/site.css`; pages add only
  page-specific CSS inline.

## Voice (field doctrine)

Say: "Apply pressure where it counts." "Detection is a deliverable."
"Signed, scoped, repeatable." Never: "hack like the bad guys",
"military-grade AI magic", "effortless, seamless, delightful".

## Deliberate exceptions to generic-detector heuristics

- Bone paper `#F5F3EE` and Inter body are the designed kit choices, not
  default picks; Sora carries the distinctive voice.
- Tracked-caps mono labels are the kit's signature label system.
