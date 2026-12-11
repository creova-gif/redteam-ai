# Engineering Standards (Antigravity, Claude, Devin, GStack)

1. **Open-Core Boundary:** Keep all core engine/console features outside `ee/` under Apache-2.0. Enterprise governance (SSO/SCIM/RBAC/chargebacks/compliance packs) belongs strictly inside `ee/`. Core tests MUST pass if `ee/` is deleted.
2. **Code Quality:** Python 3.12+, `mypy --strict`, `ruff check`, Pydantic v2. Use `decimal.Decimal` for all FinOps/cost math.
3. **Verification:** Every PR must include deterministic unit/security tests and latency/SLO checks where applicable.
