## Summary

<!-- Describe what changed and why. Link any related issue (e.g. Closes #123). -->

## Checklist

- [ ] `uv run ruff check .` and `uv run ruff format --check .` pass
- [ ] `uv run ty check` passes
- [ ] `uv run pytest --cov=altissimo --cov-report=term-missing` passes (>=90% coverage)
- [ ] Security invariants in `.agents/rules/mcp-oauth.md` are preserved (no secret/PII logging, `[google]` remains optional, no `src/altissimo/__init__.py`)
- [ ] Updated docs / `CHANGELOG.md` if user-facing behavior changed
