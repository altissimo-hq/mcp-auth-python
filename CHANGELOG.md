# Changelog

## 0.2.2 (2026-12-29)

- Exclude origins from `allowed_redirect_uris` and `extra_redirect_prefixes` from `TransportSecuritySettings.allowed_origins`, so allowlisting per-user shared relay callbacks (such as `oauth-redirect.googleusercontent.com`) never widens `/mcp`'s trusted browser `Origin` allowlist.
- Accept newline-separated (as well as comma-separated) values in `MCPAuth.from_env` list variables (such as Secret Manager–backed `<PREFIX>ALLOWED_REDIRECT_URIS`).
- Add `<PREFIX>GOOGLE_ENFORCE_HD_DOMAINS` and `MCPAuth.from_env(..., google_enforce_hd_for_domains=...)` so Google Workspace `hd` enforcement works directly with `from_env`.
- Document that `PolicyDecision.reason` is user-facing OAuth `error_description` (`#27`) and add the Gemini web per-user relay discovery & reloadable allowlist guide (`#28`).

## 0.2.1 (2026-12-28)

- Keep previously signed DCR `client_id` JWTs resolvable when `dcr_enabled=False` (`<PREFIX>DCR=false`), so operators can close `POST /register` without breaking already-registered clients while still revoking via `signing_keys` rotation (`#25`).
- Add provider-agnostic `IdentityAccessDeniedError(IdentityVerificationError)` (exported in `altissimo.mcp_auth.__all__`), subclass `GoogleAccessDeniedError` from it, and decouple `routes.py` from `google.py` (`#26`).

## 0.2.0 (2026-12-28)

### Breaking Changes

- Trimmed internal helpers from `altissimo.mcp_auth.__all__` (`OAuthCompatMiddleware`, `build_transport_security`, `RedirectPolicy`, `is_allowed_redirect_uri`, `MIN_SIGNING_KEY_BYTES`); they remain importable from their respective submodules (`http`, `presets`, `crypto`).
- Removed the unverified `WEB_IDES` redirect preset (`REQ-CLIENT-01`) and the `GOOGLE = ANTIGRAVITY` alias from `presets.py` and `__all__`.
- Raised the minimum `pydantic` floor to `>=2.12` (matching `mcp>=2.4`) and declared `anyio>=4.0` explicitly.

### Security & Protocol

- Encrypted authorization codes with AES-256-GCM (`v1.<kid>.<blob>` via `KeyRing.seal_token`/`open_token`), bound `client_id` via SHA-256 digest instead of nesting DCR client JWTs, and capped authorization code size at 4,096 bytes.
- Enforced single-use authorization codes (OAuth 2.1 §4.1.3) by keying `family_id` to `code_jti` and revoking the family on replay (`FamilyAlreadyExistsError`); tokens are now minted before persisting the family so `TokenSizeError` never leaves an orphan record.
- Enabled stateful refresh-token rotation and RFC 7009 `/revoke` for all clients (both public and confidential).
- Hardened CIMD metadata fetching against compressed response bombs (`Accept-Encoding: identity`, raw wire-byte streaming, `anyio.Semaphore` concurrency cap, in-flight singleflight coalescing, multi-IP fallback, true LRU eviction, no negative caching on transient DNS/network errors, and `fec0::/10` site-local SSRF blocking).
- Added OIDC JWKS cache TTL (`Cache-Control: max-age` clamped 300–86400s) and JWK `alg` validation.
- Switched redirect URI parsing to `urlsplit` (closing `;params` bypasses), normalized case-insensitive `Basic` auth headers, preserved raw query encoding on RFC 9207 `iss` redirects, forwarded ASGI disconnect events in `replay_receive`, and added Firestore transaction rollback + retry on 503/network errors.
- Added `SECURITY.md` with private vulnerability reporting instructions.

### Fixes & DX

- Fixed CIMD and scope-less static/DCR client `invalid_scope` failures when server `scopes` are configured, prevented refresh scope widening when initial grants are empty, and enforced a single source of truth for `mcp_path` in `build_http_app`.
- Forwarded combined ASGI lifespan events to both `mcp_app` and `fallback_app` in `wrap_asgi` (while gracefully tolerating lifespan-less apps such as Django's `ASGIHandler`).
- Added `ServiceUnavailableMiddleware` so `PolicyUnavailableError` from `check_access` returns HTTP 503 (`temporarily_unavailable`), updated `AnyOf` to ignore skipped `CallablePolicy` hooks and fall back past outages, accepted bare `asgiref.sync.sync_to_async` in `sync_runner`, and bounded `reuse_grace_seconds` (`0..300s`).
- Improved `altissimo.mcp_auth.testing`: added `__all__`, replaced bare `assert`s so contract suites remain safe under `python -O`, added `OAuthTestClient(app, auth=auth)` auto-config, and added `initialize()` / `Mcp-Session-Id` tracking.
- Split `server.py` into `config.py`, `pages.py`, `provider.py`, `routes.py`, and the `MCPAuth` facade; tightened sdist contents, added Python 3.15 and `--resolution lowest-direct` CI jobs, disabled build caching on release publish, and enforced tag-version verification.

## 0.1.0 (2026-12-27)

- Initial `0.1.0` release of `altissimo-mcp-auth` targeting MCP Authorization `2025-11-25` and `mcp>=2.4,<3`.
- Provider-agnostic `MCPAuth` facade with `GoogleIdentityProvider` (`[google]` extra), generic `OIDCIdentityProvider` (full OIDC Core 1.0 §3.1.3.7 validation + JWKS rotation), and narrow async `IdentityProvider` protocol.
- Pluggable `AccessPolicy` (`AllowAll`, `AllowEmails`, `AllowDomains`, `CallablePolicy` with `sync_runner`, `AllOf`/`AnyOf` combinators) and async `RefreshTokenStore` (`InMemoryRefreshTokenStore`, standalone REST `FirestoreRefreshTokenStore`, guarded `StatelessRefreshTokenStore`).
- Single-source composable redirect presets (`presets.py`), SSRF/DNS-pinning CIMD, size-capped DCR, `static_clients`, RFC 9728 path+root PRM, RFC 8707 resource normalization, RFC 9207 `iss`, RFC 7009 `/revoke`, HKDF-SHA256 `signing_keys` rotation, zero-JS consent & browser error pages, `current_identity()`, `wrap_asgi`, `public_paths()`, and `altissimo.mcp_auth.testing`.
