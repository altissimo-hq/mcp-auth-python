# altissimo-mcp-auth

[![CI](https://github.com/altissimo-hq/mcp-auth-python/actions/workflows/ci.yml/badge.svg)](https://github.com/altissimo-hq/mcp-auth-python/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/altissimo-mcp-auth)](https://pypi.org/project/altissimo-mcp-auth/)
[![Python](https://img.shields.io/pypi/pyversions/altissimo-mcp-auth)](https://pypi.org/project/altissimo-mcp-auth/)
[![MCP Spec 2025-11-25](https://img.shields.io/badge/MCP_Spec-2025--11--25-blue)](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
[![MCP SDK >=2.4,<3](https://img.shields.io/badge/mcp_SDK-%3E%3D2.4%2C%3C3-blue)](https://github.com/modelcontextprotocol/python-sdk)
[![Typed](https://img.shields.io/badge/typing-typed-brightgreen)](https://typing.python.org/en/latest/spec/distributing.html)
[![License](https://img.shields.io/pypi/l/altissimo-mcp-auth)](https://github.com/altissimo-hq/mcp-auth-python/blob/main/LICENSE)

OAuth 2.1 authentication layer (MCP `2025-11-25`) for remote Streamable HTTP [MCP](https://modelcontextprotocol.io) servers in Python.

[Installation](#installation) · [Quickstart](#5-minute-quickstart) · [How It Works](#how-it-works) · [Verified Clients](#verified-clients) · [Environment Variables](#environment-variables-mcpauthfrom_env) · [Documentation](#documentation)

Drop it in front of any `mcp.server.mcpserver.MCPServer` to get out-of-the-box authentication across **Claude** (`claude.ai`, Claude Desktop, Claude Mobile, Claude Code), **ChatGPT** (web, Desktop, Mobile, Codex CLI), and **Google** (Antigravity App/IDE/CLI, plus explicit per-user callbacks for Gemini web/iOS)—with **Google**, **generic OIDC** (Okta, Auth0, Entra ID, Cognito, Keycloak), or your own custom `IdentityProvider`.

> **Known client gap:** **Antigravity Web (`antigravity.google.com` / Remote Agents)** does not currently expose a UI to add custom remote MCP servers in web sessions (only Marketplace plugins). See [Known Client Gaps](https://github.com/altissimo-hq/mcp-auth-python/blob/main/docs/client-compatibility.md#known-client-gaps) for details.

## Installation

During `0.x`, pin to the minor series:

```bash
# Core install (OIDC + custom providers; no google-auth dependency)
pip install "altissimo-mcp-auth>=0.2,<0.3"

# With GoogleIdentityProvider and Cloud Firestore ADC support
pip install "altissimo-mcp-auth[google]>=0.2,<0.3"
```

Requires Python 3.11+ and `mcp>=2.4,<3`.

## 5-Minute Quickstart

```python
from mcp.server.mcpserver import MCPServer

from altissimo.mcp_auth import AllowEmails, GoogleIdentityProvider, MCPAuth, current_identity

auth = MCPAuth(
    base_url="http://127.0.0.1:8000",
    signing_keys="replace-with-at-least-32-random-bytes-secret",
    identity_provider=GoogleIdentityProvider(
        client_id="YOUR_GOOGLE_CLIENT_ID",
        client_secret="YOUR_GOOGLE_CLIENT_SECRET",
    ),
    policy=AllowEmails(["you@example.com"]),
    server_name="Hello World MCP",
)

server = MCPServer(name="hello-world", **auth.server_kwargs())


@server.tool()
def hello_world() -> str:
    ident = current_identity()
    return f"Hello, {ident.email} ({ident.subject})!"


app = auth.build_http_app(server, host="127.0.0.1")
```

Run with `uvicorn main:app --host 127.0.0.1 --port 8000` and configure `<base_url>/oauth/google/callback` (`auth.upstream_redirect_uri`) in your Google Cloud OAuth 2.0 Web Client.

For production deployments driven by environment variables, use `MCPAuth.from_env()`:

```python
auth = MCPAuth.from_env(prefix="MCP_")
```

## Key Features

- **MCP `2025-11-25` & OAuth 2.1**: RFC 9728 Protected Resource Metadata (path-inserted + root fallback, 401 `scope` & 403 `insufficient_scope`), RFC 8414 AS Metadata, RFC 8707 Resource Indicators (with URL normalization and omitted-`resource` binding), RFC 9207 `iss` parameter, RFC 7009 `/revoke` (when stateful), dual Basic/form `/token` compatibility, and PKCE `S256`.
- **Client Registration**: CIMD (SSRF-hardened with DNS-pinning, `RecursionError` JSON guard, `grant_types`/`response_types` filtering, literal loopback host matching), DCR (RFC 7591 with input & JWT size caps), and `static_clients` resolved first.
- **Pluggable Providers, Policies & Stores**:
  - `GoogleIdentityProvider` (`[google]` extra, `from_client_secret_json`, `enforce_hd_for_domains`)
  - `OIDCIdentityProvider` (full OIDC Core 1.0 §3.1.3.7 validation, asymmetric-only JWKS with rate-limited rotation)
  - `AccessPolicy` (`AllowAll`, `AllowEmails` with `allowed_subs` pinning, `AllowDomains`, `CallablePolicy` with pluggable `sync_runner`, `&` / `|` combinators, 503 on transient outage)
  - `RefreshTokenStore` (`InMemoryRefreshTokenStore`, standalone REST `FirestoreRefreshTokenStore`, guarded `StatelessRefreshTokenStore`)
- **Security Hardening**: HKDF-SHA256 subkey separation, zero-downtime `signing_keys` rotation (`kid`-bound `client_secret`), zero-JS consent page with DCR unverified labeling and `__Host-mcp_auth_*` browser-binding cookies, absolute `max_session_days` cap, PII-free `altissimo.mcp_auth` logging (`email_log_id`), and structured `on_event(AuthEvent)` audit hooks.
- **Testing Kit**: `altissimo.mcp_auth.testing` provides `FakeIdentityProvider`, `OAuthTestClient`, `assert_identity_provider_contract`, and `assert_refresh_store_contract` for monkeypatch-free tests.

## How It Works

![altissimo-mcp-auth OAuth 2.1 architecture](https://raw.githubusercontent.com/altissimo-hq/mcp-auth-python/main/docs/assets/architecture.svg)

Every interactive authorization displays a built-in zero-JavaScript consent page with strict CSP (`script-src 'none'; frame-ancestors 'none'`), `__Host-mcp_auth_*` browser binding, and spoof-resistant labeling that distinguishes verified CIMD hosts from dynamically registered (DCR) clients:

![Zero-JS consent screen comparing CIMD verified and DCR unverified clients](https://raw.githubusercontent.com/altissimo-hq/mcp-auth-python/main/docs/assets/consent-screen.svg)

## Verified Clients

Live end-to-end verified (`2026-12-27`) over HTTPS on Cloud Run with Firestore-backed refresh-token rotation:

| Client Family | Verified Surfaces | OAuth Registration | Status |
| :--- | :--- | :--- | :--- |
| **Claude** | `claude.ai` Web, Claude Desktop (macOS), Claude Mobile (iOS), Claude Code CLI (macOS) | CIMD (`CLAUDE` preset) — desktop, iOS, and CLI inherit the web connector; live refresh rotation verified | **PASS** |
| **ChatGPT / Codex** | `chatgpt.com` Web, ChatGPT Desktop (macOS), ChatGPT Mobile (iOS), Codex CLI (macOS) | CIMD (`CHATGPT` preset) — iOS inherits web; Codex CLI shares ChatGPT Desktop plugin | **PASS** |
| **Antigravity** | Antigravity App (macOS & SSH), Antigravity CLI (`agy`, macOS & Linux) | CIMD (`ANTIGRAVITY` preset) | **PASS** |
| **Gemini** | `gemini.google.com` Web, Gemini Mobile (iOS) | DCR (explicit per-user relay callback opt-in; iOS inherits web) | **PASS** |
| **Antigravity Web** | `antigravity.google.com` (Remote Agents) | Custom remote MCP servers not yet exposed in client UI (`https://antigravity.google.com/oauth/callback` pre-included in `ANTIGRAVITY` preset) | **Blocked (client gap)** |

See [docs/client-compatibility.md](https://github.com/altissimo-hq/mcp-auth-python/blob/main/docs/client-compatibility.md) for the full callback URI, `resource` parameter, and provenance matrix.

## Environment Variables (`MCPAuth.from_env`)

All names below are prefixed with `prefix` (default `"MCP_"`). Core production settings:

| Variable | Required | Default / Semantics |
| :--- | :--- | :--- |
| `BASE_URL` | Yes | Public `https://` origin with no path (or loopback `http://`) |
| `SIGNING_KEY` / `SIGNING_KEYS` | Exactly one | Single key or comma-separated rotation list (each >=32 UTF-8 bytes); mutually exclusive |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | When `google` | Google OAuth Web Client credentials (or `GOOGLE_CLIENT_SECRET_JSON`) |
| `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | When `oidc` | Generic OIDC provider configuration (`IDENTITY_PROVIDER=oidc`) |
| `ALLOWED_EMAILS` | Conditional | Comma- or newline-separated email allowlist (when no custom `policy` is passed) |
| `REFRESH_STORE` | Yes on HTTPS / Cloud Run | `memory` (loopback default only) \| `firestore` \| `stateless` |

<details>
<summary>All environment variables (full 24-option reference)</summary>

| Variable | Required | Default / Semantics |
| :--- | :--- | :--- |
| `BASE_URL` | Yes | Public `https://` origin with no path (or loopback `http://`) |
| `SIGNING_KEY` / `SIGNING_KEYS` | Exactly one | Single key or comma-separated rotation list (each >=32 UTF-8 bytes); mutually exclusive |
| `IDENTITY_PROVIDER` | No | `google` (default) \| `oidc` |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | When `google` | Google OAuth Web Client credentials (mutually exclusive with `GOOGLE_CLIENT_SECRET_JSON`) |
| `GOOGLE_CLIENT_SECRET_JSON` | Alternative | Raw Google Cloud Console `"web"` JSON string |
| `GOOGLE_ENFORCE_HD_DOMAINS` | No | Comma- or newline-separated Google Workspace domains requiring a matching `hd` claim |
| `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | When `oidc` | Generic OIDC provider configuration |
| `SERVER_NAME` | No | `"MCP Server"` (shown on consent & error pages) |
| `SCOPES` | No | Comma- or space-separated MCP scopes (decoupled from upstream OIDC scopes) |
| `CONSENT_SCREEN` | No | `always` (default) \| `auto` \| `never` |
| `ALLOWED_EMAILS` | Conditional | Comma- or newline-separated email allowlist (when no custom `policy` is passed) |
| `ALLOWED_SUBS` | No | Comma- or newline-separated immutable upstream `subject` IDs to pin |
| `ACCESS_TOKEN_TTL` | No | `3600`s (bounds `60`-`86400`) |
| `REFRESH_TOKEN_TTL` | No | `2592000`s / 30d (bounds `300`-`7776000`) |
| `REFRESH_GRACE_SECONDS` | No | `60`s (bounds `0`-`300`) |
| `MAX_SESSION_DAYS` | No | `90` days (positive integer) |
| `CIMD`, `DCR` | No | `true` / `true` |
| `CIMD_ALLOWED_HOSTS` | No | Comma- or newline-separated CIMD hostname allowlist |
| `ALLOWED_REDIRECT_URIS` | No | Comma- or newline-separated extra exact callback URLs (for example per-user Gemini relay URLs) |
| `EXTRA_REDIRECT_PREFIXES` | No | Comma- or newline-separated extra callback URL prefixes |
| `REFRESH_STORE` | Yes on HTTPS / Cloud Run | `memory` (loopback default only) \| `firestore` \| `stateless` |
| `FIRESTORE_PROJECT` | When `firestore` | Falls back to `GOOGLE_CLOUD_PROJECT` |
| `FIRESTORE_DATABASE` | No | `(default)` |
| `FIRESTORE_COLLECTION` | No | `mcp_auth_refresh_families` |

</details>

Generate a signing key with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## Documentation

- [Custom Providers, Generic OIDC & SQL Refresh Stores](https://github.com/altissimo-hq/mcp-auth-python/blob/main/docs/providers-and-stores.md)
- [Cloud Run, Co-Hosted Django/IAP Deployment & Migration Checklist](https://github.com/altissimo-hq/mcp-auth-python/blob/main/docs/deployment-and-migration.md)
- [Live-Client Compatibility Matrix & Release Checklist](https://github.com/altissimo-hq/mcp-auth-python/blob/main/docs/client-compatibility.md)
- [Runnable Hello World Demo](https://github.com/altissimo-hq/mcp-auth-python/blob/main/examples/hello_world/README.md)
- [Full Requirements Specification](https://github.com/altissimo-hq/mcp-auth-python/blob/main/docs/requirements.md)
- [Contributing Guide](https://github.com/altissimo-hq/mcp-auth-python/blob/main/CONTRIBUTING.md) · [Security Policy](https://github.com/altissimo-hq/mcp-auth-python/blob/main/SECURITY.md) · [Changelog](https://github.com/altissimo-hq/mcp-auth-python/blob/main/CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](https://github.com/altissimo-hq/mcp-auth-python/blob/main/LICENSE).
