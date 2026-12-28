# AGENTS.md

`altissimo-mcp-auth` adds OAuth 2.1 authentication (MCP `2025-11-25`) to remote Streamable HTTP MCP servers.

- `src/altissimo/mcp_auth/server.py`: `MCPAuth` facade tying together `config.py`, `provider.py`, `routes.py`, and `pages.py`.
- `src/altissimo/mcp_auth/provider.py`: internal `OAuthAuthorizationServerProvider` implementation.
- `src/altissimo/mcp_auth/routes.py` & `pages.py`: browser consent/start/callback handlers and zero-JS HTML renderers.
- `src/altissimo/mcp_auth/config.py`: URL/TTL validators and `from_env` parsing.
- `src/altissimo/mcp_auth/http.py`: `OAuthCompatMiddleware`, `build_transport_security`, and `wrap_asgi`.
- `src/altissimo/mcp_auth/crypto.py`: HKDF-SHA256 subkeys, `KeyRing` JWT signing & AES-GCM auth-code sealing, and `email_log_id`.
- `src/altissimo/mcp_auth/presets.py`: single-source redirect URI presets and strict URL parsing.
- `src/altissimo/mcp_auth/cimd.py`: SSRF-guarded DNS-pinning CIMD fetcher and client models.
- `src/altissimo/mcp_auth/google.py`, `oidc.py`, `identity.py`: upstream `IdentityProvider` protocol and built-ins.
- `src/altissimo/mcp_auth/policies.py`: `AccessPolicy` protocol, built-ins, and combinators.
- `src/altissimo/mcp_auth/stores.py`: async `RefreshTokenStore` protocol and built-ins.
- `src/altissimo/mcp_auth/context.py`: `current_identity()` / `get_current_identity()`.
- `src/altissimo/mcp_auth/testing.py`: `FakeIdentityProvider`, `OAuthTestClient`, and contract suites.
- `docs/requirements.md`: finalized requirements specification.

`altissimo` is a namespace package shared with other libraries. Never add `src/altissimo/__init__.py`.

## Rules

- [mcp-oauth.md](.agents/rules/mcp-oauth.md): security invariants and the tests that guard them. Read it before any change.
- [code-comments.md](.agents/rules/code-comments.md): comments and docstrings.

`.agents/` is canonical. `CLAUDE.md` and `.claude/` only point there.

## Checks

```bash
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run pytest --cov=altissimo --cov-report=term-missing
```
