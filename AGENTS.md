# AGENTS.md

`altissimo-mcp-auth` adds Google sign-in (OAuth 2.1) to remote MCP servers.

- `src/altissimo/mcp_auth/provider.py`: settings, the OAuth server, refresh token stores, and client metadata fetching.
- `src/altissimo/mcp_auth/http.py`: builds the ASGI app.

`altissimo` is a namespace package shared with other libraries. Never add `src/altissimo/__init__.py`.

## Rules

- [mcp-oauth.md](.agents/rules/mcp-oauth.md): security invariants and the tests that guard them. Read it before any change.
- [code-comments.md](.agents/rules/code-comments.md): comments and docstrings.

`.agents/` is canonical. `CLAUDE.md` and `.claude/` only point there.

## Checks

```bash
uv run ruff check
uv run ruff format --check
uv run ty check src
uv run pytest
```
