# Live-Client Compatibility Matrix & Release Checklist

> **Important:** Testing against MCP Inspector alone does **not** prove `claude.ai`, ChatGPT, or Antigravity compatibility. Before tagging `v0.1.0` (and at every minor release), run a full live sign-in + tool-call + refresh pass against `examples/hello_world` deployed over HTTPS and record the observed results below.

## Live-Client Compatibility Matrix (`0.1.0`)

| Client | Version / Date Verified | Registration (DCR / CIMD) | Observed `resource` Param | Callback URI & Provenance | Consent + Browser-Binding Cookie Survives? | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **claude.ai (Web / Personal)** | `2026-12-27` | CIMD (`https://claude.ai/oauth/mcp-oauth-client-metadata`) | `https://<host>/mcp` | `https://claude.ai/api/mcp/auth_callback` (`CLAUDE` preset, verified `2026-12-27`) | Yes (consent + `__Host-mcp_auth_signin` survived; Firestore family created) | **PASS** |
| **Claude Desktop (macOS)** | `2026-12-27` | CIMD (synced from `claude.ai`) | `https://<host>/mcp` | `https://claude.ai/api/mcp/auth_callback` (`CLAUDE` preset, verified `2026-12-27`) | Yes (reuses `claude.ai` connector & auth; no separate local install required) | **PASS** |
| **Claude Mobile (iOS)** | `2026-12-27` | CIMD (synced from `claude.ai`) | `https://<host>/mcp` | `https://claude.ai/api/mcp/auth_callback` (`CLAUDE` preset, verified `2026-12-27`) | Yes (reuses `claude.ai` connector & auth; no separate mobile setup required) | **PASS** |
| **Claude Code CLI (macOS)** | `2026-12-27` | CIMD (synced from `claude.ai`) | `https://<host>/mcp` | `https://claude.ai/api/mcp/auth_callback` (`CLAUDE` preset, verified `2026-12-27`) | Yes (reuses `claude.ai` connector; also live-verified Firestore refresh-token rotation + IPv6 DNS-pinned CIMD fetch) | **PASS** |
| **ChatGPT (Web / Personal / Free)** | `2026-12-27` | CIMD (`https://chatgpt.com/oauth/client.json`, negotiates `"none"` via `token_endpoint_auth_methods_supported`) | `https://<host>/mcp` | `https://chatgpt.com/connector_platform_oauth_redirect` (`CHATGPT` preset, verified `2026-12-27`) | Yes (consent + `__Host-mcp_auth_signin` survived; Firestore family created) | **PASS** |
| **ChatGPT Desktop (macOS)** | `2026-12-27` | CIMD (`https://chatgpt.com/oauth/client.json`) | `https://<host>/mcp` | `https://chatgpt.com/connector_platform_oauth_redirect` (`CHATGPT` preset, verified `2026-12-27`) | Yes (requires adding the plugin separately in Desktop app; consent + `__Host-mcp_auth_signin` survived; Firestore family created) | **PASS** |
| **ChatGPT Mobile (iOS)** | `2026-12-27` | CIMD (synced from `chatgpt.com`) | `https://<host>/mcp` | `https://chatgpt.com/connector_platform_oauth_redirect` (`CHATGPT` preset, verified `2026-12-27`) | Yes (reuses `chatgpt.com` connector & auth; no separate mobile setup required) | **PASS** |
| **Codex CLI (macOS)** | `2026-12-27` | CIMD (shared with ChatGPT Desktop / Codex app) | `https://<host>/mcp` | `https://chatgpt.com/connector_platform_oauth_redirect` (`CHATGPT` preset, verified `2026-12-27`) | Yes (reuses ChatGPT Desktop plugin & auth; no separate CLI setup required) | **PASS** |
| **Antigravity App (macOS & SSH)** | `2026-12-27` | CIMD (`https://antigravity.google/oauth/client-metadata.json`) | `https://<host>/mcp` | `https://antigravity.google/oauth-callback` (`ANTIGRAVITY` preset, verified `2026-12-27`) | Yes (consent + `__Host-mcp_auth_signin` survived; Firestore family created; `whoami` verified on macOS + SSH) | **PASS** |
| **Antigravity CLI (`agy`, macOS & Linux)** | `2026-12-27` | CIMD (`https://antigravity.google/oauth/client-metadata.json`) | `https://<host>/mcp` | `https://antigravity.google/oauth-callback` (`ANTIGRAVITY` preset, verified `2026-12-27`) | Yes (shares `mcp_config.json` with App, separate token store authenticated via `/mcp`; verified on both macOS and headless Linux VM) | **PASS** |
| **Antigravity IDE** | _Pending manual pass_ | CIMD (`https://antigravity.google/oauth/client-metadata.json`) / DCR | _Record exact value or omitted_ | `https://antigravity.google/oauth-callback` (`ANTIGRAVITY` preset) | _Verify_ | Pending |
| **Antigravity Web / Remote Agents (`antigravity.google.com`)** | Checked `2026-12-27` | DCR / pre-registered (Marketplace plugins only) | _N/A — custom servers unsupported in client UI_ | `https://antigravity.google.com/oauth/callback` (pre-included in `ANTIGRAVITY` preset) | _N/A_ | **Blocked (client gap)** |
| **Gemini CLI** | Checked `2026-12-27` | DCR | _N/A — individual sign-in sunset by Google in favor of `agy`_ | `http://127.0.0.1:<port>/...` / `http://localhost:<port>/...` (`LOOPBACK` preset still works for API-key/Enterprise setups) | _N/A_ | **Superseded by `agy`** |
| **Gemini Web (`gemini.google.com`, Personal)** | `2026-12-27` | DCR (`client_secret_post`, filtered 6 relay URIs to 1) | `https://<host>/mcp` | Exact `https://oauth-redirect.googleusercontent.com/r/<per-user-id>` (explicit opt-in; NEVER in built-in presets, verified `2026-12-27`) | Yes (consent + `__Host-mcp_auth_signin` survived) | **PASS** |
| **Gemini Mobile (iOS)** | `2026-12-27` | DCR (synced from `gemini.google.com`) | `https://<host>/mcp` | Reuses `gemini.google.com` connector & auth (verified `2026-12-27`) | Yes (reuses web connector & auth; no separate mobile setup required) | **PASS** |
| **Cursor Web / VS Code Web (`WEB_IDES`, opt-in)** | _Pending manual pass_ | DCR | _Record exact value or omitted_ | `https://www.cursor.com/agents/mcp/oauth/callback`, `https://vscode.dev/redirect` (drop any unverified URL before release) | _Verify_ | Pending |

## Known Client Gaps

- **Google Antigravity Web (`antigravity.google.com` / Remote Agents):** As of `2026-12-27`, `antigravity.google.com/remote/customizations` only supports Marketplace plugins and skills and provides no way to attach a custom remote MCP server to web sessions. Custom remote MCP servers must currently be added in the Antigravity desktop App, IDE, or CLI (`agy`). The `ANTIGRAVITY` redirect preset already includes the documented Remote Agents callback (`https://antigravity.google.com/oauth/callback`), and this matrix will be updated and verified once Google adds custom MCP server support to Antigravity Web.

## Manual Pre-Release Verification Checklist

For each client row above:

1. Deploy `examples/hello_world` to Cloud Run with `MCP_REFRESH_STORE=firestore` and `MCP_ALLOWED_EMAILS=<your-email>`.
2. Add the server URL (`https://<service-url>/mcp`) as a remote MCP connector in the client.
3. Confirm the consent page displays the expected client anchor (verified CIMD host or unverified DCR + redirect host), approve consent, and sign in with Google.
4. Confirm the `hello_world` tool returns your verified `email` and `subject`.
5. Wait for or trigger a refresh token exchange and confirm tool calls continue succeeding.
6. Disconnect the connector (where supported) and confirm `/revoke` revokes the refresh family in Firestore.
7. Update the table above with the verification date, observed `resource`, and callback URL provenance before tagging `v0.1.0`.
