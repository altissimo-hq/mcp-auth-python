# Changelog

## 0.1.0 (unreleased)

- Initial `0.1.0` release of `altissimo-mcp-auth` targeting MCP Authorization `2025-11-25` and `mcp>=2.4,<3`.
- Provider-agnostic `MCPAuth` facade with `GoogleIdentityProvider` (`[google]` extra), generic `OIDCIdentityProvider` (full OIDC Core 1.0 §3.1.3.7 validation + JWKS rotation), and narrow async `IdentityProvider` protocol.
- Pluggable `AccessPolicy` (`AllowAll`, `AllowEmails`, `AllowDomains`, `CallablePolicy` with `sync_runner`, `AllOf`/`AnyOf` combinators) and async `RefreshTokenStore` (`InMemoryRefreshTokenStore`, standalone REST `FirestoreRefreshTokenStore`, guarded `StatelessRefreshTokenStore`).
- Single-source composable redirect presets (`presets.py`), SSRF/DNS-pinning CIMD, size-capped DCR, `static_clients`, RFC 9728 path+root PRM, RFC 8707 resource normalization, RFC 9207 `iss`, RFC 7009 `/revoke`, HKDF-SHA256 `signing_keys` rotation, zero-JS consent & browser error pages, `current_identity()`, `wrap_asgi`, `public_paths()`, and `altissimo.mcp_auth.testing`.
