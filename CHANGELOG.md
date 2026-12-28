# Changelog

## Unreleased

- Harden CIMD fetch against compressed response bombs (`Accept-Encoding: identity`, raw wire streaming, concurrency cap, singleflight coalescing, IP fallback, true LRU, `fec0::/10` site-local SSRF block).
- Enforce single-use authorization codes (OAuth 2.1 §4.1.3) and stateful refresh rotation / `/revoke` for all clients including confidential clients.
- Fix CIMD / scope-less static client `invalid_scope` when server `scopes` are configured, prevent refresh scope widening, enforce single-source `mcp_path`, add OIDC JWKS TTL + JWK `alg` check, run fallback ASGI lifespan in `wrap_asgi`, and return HTTP 503 on `check_access` policy outages.
- Refine `AnyOf` combinator semantics (skipped hooks abstain; break-glass fallback on outages), support bare `asgiref.sync.sync_to_async` in `sync_runner`, bound store `reuse_grace_seconds` (0-300s), and improve `altissimo.mcp_auth.testing` (explicit assertions, stateful `Mcp-Session-Id`, `auth=` auto-config).
- Remove unverified `WEB_IDES` preset (`REQ-CLIENT-01`), tighten sdist packaging, and add Python 3.15 + lowest-direct CI coverage.

## 0.1.0 (2026-12-27)

- Initial `0.1.0` release of `altissimo-mcp-auth` targeting MCP Authorization `2025-11-25` and `mcp>=2.4,<3`.
- Provider-agnostic `MCPAuth` facade with `GoogleIdentityProvider` (`[google]` extra), generic `OIDCIdentityProvider` (full OIDC Core 1.0 §3.1.3.7 validation + JWKS rotation), and narrow async `IdentityProvider` protocol.
- Pluggable `AccessPolicy` (`AllowAll`, `AllowEmails`, `AllowDomains`, `CallablePolicy` with `sync_runner`, `AllOf`/`AnyOf` combinators) and async `RefreshTokenStore` (`InMemoryRefreshTokenStore`, standalone REST `FirestoreRefreshTokenStore`, guarded `StatelessRefreshTokenStore`).
- Single-source composable redirect presets (`presets.py`), SSRF/DNS-pinning CIMD, size-capped DCR, `static_clients`, RFC 9728 path+root PRM, RFC 8707 resource normalization, RFC 9207 `iss`, RFC 7009 `/revoke`, HKDF-SHA256 `signing_keys` rotation, zero-JS consent & browser error pages, `current_identity()`, `wrap_asgi`, `public_paths()`, and `altissimo.mcp_auth.testing`.
