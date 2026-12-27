---
trigger: always_on
description: Security invariants for the OAuth server.
---

# MCP OAuth security invariants

Environment variable names below omit the prefix set by `AppInfo.env_prefix`.

- Never log full email addresses, client secrets, Google OAuth secrets, signing keys, authorization codes, ID tokens, cookies, refresh token `jti`/full family IDs, Google ADC bearer tokens, or access/refresh tokens; log keyed `email_hash=` digests (and at most 8-char family prefixes) for auth outcomes.
  Guarded by `tests/test_oauth.py::test_streamable_http_full_google_oauth_flow_pkce_refresh_and_log_hygiene`, `tests/test_oauth.py::test_streamable_http_mixed_callbacks_exact_and_boundary_matching`, `tests/test_oauth.py::test_streamable_http_token_auth_methods_dual_secret_and_logging`, `tests/test_oauth.py::test_streamable_http_public_client_refresh_rotation_and_reuse_detection`, and `tests/test_oauth.py::test_firestore_refresh_token_store_rest_protocol_contention_and_errors`.
- Rotate refresh tokens for all public OAuth clients (`token_endpoint_auth_method == "none"`, including CIMD and public DCR clients) atomically via `RefreshTokenStore`: presenting the immediately preceding `previous_jti` within `REFRESH_REUSE_GRACE_SECONDS` (60s) returns the already-rotated `current_jti` without rotating again, while presenting any older token, `previous_jti` after the grace window, or a revoked family immediately revokes the entire token family and rejects with `invalid_grant`; store failures fail closed with HTTP 503 (`temporarily_unavailable`). Confidential DCR clients remain stateless.
  Guarded by `tests/test_oauth.py::test_streamable_http_public_client_refresh_rotation_and_reuse_detection`, `tests/test_oauth.py::test_streamable_http_public_client_concurrent_refresh_grace_window`, `tests/test_oauth.py::test_streamable_http_confidential_dcr_client_stays_stateless`, `tests/test_oauth.py::test_firestore_refresh_token_store_rest_protocol_contention_and_errors`, and `tests/test_oauth.py::test_refresh_store_config_validation_and_memory_bounds`.
- Match redirect URIs against exact allowlisted URLs (`DEFAULT_ALLOWED_REDIRECT_URIS` and `ALLOWED_REDIRECT_URIS`), loopback callbacks, or path-boundary prefixes (`DEFAULT_ALLOWED_REDIRECT_PREFIXES` and `EXTRA_REDIRECT_PREFIXES`). Reject fragments, embedded credentials, literal or percent-encoded dot segments (`%2e`/`%2E`), and backslashes (`\`/`%5c`), and drop disallowed callbacks from mixed registration lists.
  Guarded by `tests/test_oauth.py::test_streamable_http_health_discovery_and_dcr_allowlist`, `tests/test_oauth.py::test_streamable_http_mixed_callbacks_exact_and_boundary_matching`, and `tests/test_oauth.py::test_redirect_uri_normalization_rejects_encoded_dots_and_backslashes`.
- Never allow a whole host or shared relay origin in `DEFAULT_ALLOWED_REDIRECT_PREFIXES` or in deployment defaults; per-user relay callbacks must be configured as exact URLs through `ALLOWED_REDIRECT_URIS`.
- Enforce CIMD invariants whenever `CIMD=true`: validate URL client IDs (`https` only, default port, non-empty path, no IP literals/userinfo/fragments, optional `CIMD_ALLOWED_HOSTS`), reject fetches if any resolved IP is non-global or multicast/reserved and pin the connection to the validated IP (preserving `Host` and SNI), require exact `client_id` match and public-client auth (`none` only) without logging document bodies, filter document `redirect_uris` through `is_allowed_redirect_uri` (with literal-host RFC 8252 §7.3 loopback port matching), carry the verified client-ID host in the signed consent JWT without refetching on consent, and show the loopback callback warning on the consent screen.
  Guarded by `tests/test_oauth.py::test_cimd_ssrf_guards_and_dns_pinning`, `tests/test_oauth.py::test_cimd_document_validation_and_fetch_limits`, `tests/test_oauth.py::test_streamable_http_cimd_redirect_matching_and_allowlist`, `tests/test_oauth.py::test_cimd_cache_ttl_clamping_failure_cache_eviction_and_host_allowlist`, and `tests/test_oauth.py::test_streamable_http_cimd_full_flow_claude_code_and_log_hygiene`.
- Enforce `ALLOWED_EMAILS` (with verified Google email) and optional `ALLOWED_SUBS` at sign-in, on every Bearer access token, and on every refresh token exchange.
  Guarded by `tests/test_oauth.py::test_streamable_http_full_google_oauth_flow_pkce_refresh_and_log_hygiene` and `tests/test_oauth.py::test_streamable_http_google_sub_pinning`.
- Preserve `auth_time` across token refreshes and cap total stateless session lifetime at `MAX_SESSION_DAYS` (clamping refresh `exp` and rejecting expired sessions).
  Guarded by `tests/test_oauth.py::test_streamable_http_max_session_lifetime_caps_refresh`.
- Require per-client user consent with CSRF cookie verification, HTML-escaped client names, and anti-framing/no-store headers (`Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Cache-Control: no-store`), and bind the Google callback to the browser that approved consent via the sign-in cookie.
  Guarded by `tests/test_oauth.py::test_streamable_http_full_google_oauth_flow_pkce_refresh_and_log_hygiene` and `tests/test_oauth.py::test_streamable_http_consent_deny_xss_escaping_and_localhost_cookie`.
- Fail fast at startup if a required setting is missing or the signing key is shorter than `MIN_SIGNING_KEY_BYTES`.
  Guarded by `tests/test_config.py::test_from_env_names_the_missing_variable` and `tests/test_config.py::test_from_env_rejects_short_signing_key_and_defaults_collection`.
- Keep `AppInfo.app_id` in every token type, cookie name, and derived key, so one server never accepts another's tokens. Never change how these names are built: it signs out every user of every deployed server.
  Guarded by `tests/test_config.py::test_tokens_from_one_app_are_refused_by_another_sharing_its_key` and `tests/test_config.py::test_advocu_wire_names_are_stable`.
- HTML-escape every configured name on the consent page.
  Guarded by `tests/test_config.py::test_consent_page_escapes_configured_names`.
- Enforce DNS-rebinding `Host` header validation on `/mcp` while keeping `/health` reachable for probes without echoing request headers.
  Guarded by `tests/test_oauth.py::test_streamable_http_health_discovery_and_dcr_allowlist` and `tests/test_oauth.py::test_streamable_http_full_google_oauth_flow_pkce_refresh_and_log_hygiene`.
- Keep per-user deployment values (allowlisted emails, per-user callback URLs, GCP project IDs, service URLs, and secrets) in the deployer's own environment or Terraform variables, never in this repository.
