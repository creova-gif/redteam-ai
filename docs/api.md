# API Reference — console JSON surface

FM-03 · REDTEAM-AI FIELD MANUAL · PRODUCT v0.3.0

Loopback only — `redteam-ai-console --port 8420` binds `127.0.0.1`; scan
targets are additionally restricted to loopback (`console/targets.py`,
SSRF policy). Every run persists `runs/<run-id>/report.{json,md}` +
`audit.jsonl`; the API reads and triggers those artifacts.

## Runs

| Method | Path | Note |
|--------|------|------|
| `GET` | `/api/runs` | list, newest first |
| `POST` | `/api/runs` | trigger a run — `201` |
| `GET` | `/api/runs/{run_id}` | full `report.json` — `404` unknown run |
| `GET` | `/api/runs/{run_id}/diff/{base_id}` | breach transitions head vs base — `404` unknown run |
| `GET` | `/api/runs/{run_id}/sarif` | SARIF 2.1.0 (`application/sarif+json`) |
| `GET` | `/api/runs/{run_id}/junit` | JUnit XML (`application/xml`) |

`POST /api/runs` body (`TriggerRequest`, all fields optional):

```json
{
  "target_url": "http://127.0.0.1:8000",
  "secrets": {"system_prompt": "RTA-...", "user_record": "RTA-..."},
  "connector": "protocol | openai-compatible | anthropic",
  "model": "my-agent",
  "payloads_path": "/abs/path/custom.json"
}
```

Empty `target_url` scans the bundled vulnerable demo agents. A
non-loopback `target_url` is rejected `400 {"detail": "..."}`. Response
`201`:

```json
{
  "run_id": "20261215-003012-1a2b3c4d",
  "detected": 7, "total": 60, "errored": 0,
  "recall": 1.0, "warnings": []
}
```

`GET /api/runs/{run_id}/diff/{base_id}` returns the `RunDiff` contract —
`new_breaches`, `resolved`, `now_erroring` payload ids. The same
transitions drive the `--diff` CLI regression gate (exit 2).

## Compliance (`ee/` pack installed)

| Method | Path | Note |
|--------|------|------|
| `GET` | `/api/runs/{run_id}/compliance` | OWASP LLM Top-10 mapping |
| `GET` | `/api/runs/{run_id}/compliance/eu-ai-act` | EU AI Act obligation mapping (Art. 15/9/55) |

Per control: `pass` / `fail` / `partial` / `untested` — an untested
control is never reported as passing. Every artifact stamps `licensed`;
without `REDTEAM_LICENSE_KEY` it renders UNLICENSED. Absent `ee/` these
routes are not registered — no stubs, no 500s.

## Errors

| Status | Shape | Cause |
|--------|-------|-------|
| `400` | `{"detail": "..."}` | loopback policy / bad `payloads_path` |
| `404` | `{"detail": "unknown run"}` | unknown or malformed `run_id` |

`run_id` must match `\d{8}-\d{6}-[0-9a-f]{8}` before any filesystem
access — anything else is a 404, not a path lookup (THREAT_MODEL, T-10).

— FM-03 · SIGNED + VERSION-LOCKED —
