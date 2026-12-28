# MCP OAuth security invariants

Environment variable names below omit the prefix set by `MCPAuth.from_env(prefix=...)` (default `MCP_`).

- Never log full email addresses, client secrets, upstream OAuth secrets, signing keys, authorization codes, ID tokens, cookies, refresh token `jti`/full family IDs, Google ADC bearer tokens, or access/refresh tokens; log keyed `email_hash=` digests (and at most 8-char family prefixes) on the `altissimo.mcp_auth` logger.
  Guarded by `tests/test_oauth_flows.py::test_revocation_refresh_reuse_session_cap_503_outage_events_and_log_hygiene` and `tests/test_stores.py::test_firestore_contention_retry_and_error_log_hygiene`.
- Keep `[google]` optional: never import `google.auth` or `google.oauth2` at top level anywhere in `altissimo.mcp_auth`; import lazily in `GoogleIdentityProvider` and `FirestoreRefreshTokenStore` ADC paths with an `ImportError` naming `pip install "altissimo-mcp-auth[google]"`.
  Guarded by `.github/workflows/ci.yml` core-only venv job and `tests/test_config_and_crypto.py::test_anti_requirements_branding_and_shared_relay_exclusion`.
- Rotate refresh tokens for all public OAuth clients (`token_endpoint_auth_method == "none"`, including CIMD, public DCR, and public `static_clients`) atomically via `RefreshTokenStore`: presenting `previous_jti` within `refresh_grace_seconds` (default 60s) returns the already-rotated `current_jti` without rotating again, while presenting any older token, `previous_jti` after grace, or a revoked family revokes the entire family and rejects with `invalid_grant`; store/policy outages during refresh fail closed with HTTP 503 (`temporarily_unavailable`) without burning the refresh token.
  Guarded by `tests/test_stores.py::test_in_memory_store_passes_contract`, `tests/test_stores.py::test_firestore_store_passes_contract`, and `tests/test_oauth_flows.py::test_revocation_refresh_reuse_session_cap_503_outage_events_and_log_hygiene`.
- Require explicit `refresh_store` on HTTPS and Cloud Run (`K_SERVICE`), and reject `StatelessRefreshTokenStore()` with public clients enabled unless `allow_stateless_public_refresh=True` is explicitly passed (OAuth 2.1 §4.3.1).
  Guarded by `tests/test_config_and_crypto.py::test_refresh_store_fail_fast_https_cloud_run_and_stateless_guard`.
- Keep all built-in redirect presets in `presets.py`; never add shared multi-tenant relay origins (such as `https://oauth-redirect.googleusercontent.com`) to built-in presets. Enforce strict structural redirect parsing (reject fragments, userinfo, backslashes, iteratively decoded dot segments, invalid ports, private-use URI schemes, and non-loopback `http://`).
  Guarded by `tests/test_presets_and_cimd.py` and `tests/test_config_and_crypto.py::test_anti_requirements_branding_and_shared_relay_exclusion`.
- Enforce CIMD SSRF & DNS-pinning invariants whenever `cimd_enabled=True`: HTTPS only, default port, non-empty path, no IP literals/userinfo/fragments, reject fetches if any resolved IP is non-global/multicast/reserved, connect directly to the pinned IP with `Host` and TLS `sni_hostname`, catch `RecursionError` on untrusted JSON, filter `grant_types`/`response_types`, reject `private_key_jwt`/`jwks_uri`, and enforce literal loopback host matching (`localhost`, `127.0.0.1`, `[::1]` are not interchangeable).
  Guarded by `tests/test_presets_and_cimd.py::test_cimd_ssrf_guards_dns_pinning_and_recursion_error`, `test_cimd_document_validation_fetch_limits_and_caching`, and `test_cimd_literal_loopback_host_matching`.
- Enforce HKDF-SHA256 subkey separation, `signing_keys` >= 32 UTF-8 bytes, `kid`-bound DCR `client_secret` derivation, and DCR revocation on key removal.
  Guarded by `tests/test_config_and_crypto.py::test_signing_key_validation_and_hkdf_separation` and `test_key_rotation_kid_bound_client_secret_and_dcr_revocation`.
- Enforce OIDC Core 1.0 §3.1.3.7 ID token claim validation, asymmetric-only algorithm allowlist, rate-limited JWKS rotation, and never default missing/non-boolean `email_verified` to `True`.
  Guarded by `tests/test_providers_and_policies.py::test_oidc_provider_full_core_validation_jwks_rotation_and_entra_email_verified`.
- Enforce per-client consent with DCR unverified labeling, banned untrusted metadata URIs (`logo_uri`/`client_uri`/`tos_uri`/`policy_uri`), HTML escaping, strict CSP (`script-src 'none'`, `frame-ancestors 'none'`), `__Host-mcp_auth_*` cookies, browser binding, and zero-JS HTML error pages for missing/invalid state or unbound browsers.
  Guarded by `tests/test_oauth_flows.py::test_consent_spoofing_defense_error_pages_and_modes` and `tests/test_edge_cases.py::test_consent_deny_csrf_errors_callback_errors_and_health_middleware`.
- Bind RFC 8707 `resource` (never `None` when omitted), emit exact RFC 9207 `iss` matching AS metadata byte-for-byte, cap DCR inputs and access-token JWTs (<= 4,096 bytes), and never copy policy `extra_claims` into refresh tokens.
  Guarded by `tests/test_oauth_flows.py`.
- Zero consumer branding (`advocu`, private org domains/scopes/services) anywhere in library code (`ANTI-01`).
  Guarded by `tests/test_config_and_crypto.py::test_anti_requirements_branding_and_shared_relay_exclusion`.
