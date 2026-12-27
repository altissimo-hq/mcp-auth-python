# altissimo-mcp-auth

Google sign-in for remote [MCP](https://modelcontextprotocol.io) servers written in Python.

It adds an OAuth 2.1 authorization server to your MCP server. People sign in with Google, and only
the accounts you list get in. The code was extracted from [advocu](https://github.com/lukwam/advocu).

## What it handles

- Client registration by Client ID Metadata Documents (CIMD) and Dynamic Client Registration (DCR)
- The callbacks used by Claude, ChatGPT, Antigravity, and clients that listen on localhost
- A consent page for each client, before Google sign-in
- PKCE, short-lived access tokens, and rotating refresh tokens with reuse detection
- Refresh token storage in memory or Firestore

## Install

```bash
pip install altissimo-mcp-auth
```

## Use

```python
from mcp.server.mcpserver import MCPServer

from altissimo.mcp_auth import AppInfo, GoogleAuthConfig, GoogleOAuthProvider, create_http_app

APP = AppInfo(app_id="notes", display_name="Notes")


def create_server(auth, provider):
    server = MCPServer(name="notes", auth=auth, auth_server_provider=provider)

    @server.tool()
    def hello() -> str:
        return "Hello"

    return server


def create_app():
    provider = GoogleOAuthProvider(GoogleAuthConfig.from_env(APP))
    return create_http_app(create_server, provider, host="0.0.0.0")
```

Run it with any ASGI server, such as `uvicorn --factory main:create_app`. Clients connect to
`<base URL>/mcp`. `GET /health` needs no sign-in.

In Google Cloud, create an OAuth web client with the redirect URI
`<base URL>/oauth/google/callback`.

## Settings

`GoogleAuthConfig.from_env` reads these variables. Each starts with the app's prefix, which is
`NOTES_MCP_` in the example above.

| Variable | Required | Meaning |
| --- | --- | --- |
| `BASE_URL` | Yes | Public URL of the server, without a path |
| `GOOGLE_CLIENT_ID` | Yes | Google OAuth client ID |
| `GOOGLE_CLIENT_SECRET` | Yes | Google OAuth client secret |
| `SIGNING_KEY` | Yes | At least 32 bytes, such as from `openssl rand -hex 32` |
| `ALLOWED_EMAILS` | Yes | Comma-separated Google accounts that may sign in |
| `ALLOWED_SUBS` | No | Comma-separated Google account IDs, checked as well as the email |
| `ALLOWED_REDIRECT_URIS` | No | Extra callback URLs, matched exactly |
| `EXTRA_REDIRECT_PREFIXES` | No | Extra callback URL prefixes |
| `ALLOW_GEMINI` | No | Set to `true` to accept every Gemini user's callback URL. See [Gemini](#gemini). Default: `false` |
| `MAX_SESSION_DAYS` | No | Days before a full sign-in is needed again. Default: 90 |
| `CIMD`, `DCR` | No | Set to `false` to turn off one way of registering clients |
| `CIMD_ALLOWED_HOSTS` | No | Limits which hosts may serve client metadata |
| `REFRESH_STORE` | No | `memory` (default) or `firestore` |
| `FIRESTORE_PROJECT` | For Firestore | Defaults to `GOOGLE_CLOUD_PROJECT` |
| `FIRESTORE_DATABASE` | No | Default: `(default)` |
| `FIRESTORE_COLLECTION` | No | Default: `<app_id>_refresh_families` |

On Cloud Run, use `firestore`. With `memory`, most clients must sign in again after a restart.

Don't change `app_id` or `SIGNING_KEY` on a running server unless you want to sign everyone out.

### Gemini

Gemini gives each person's connection its own callback URL. There are two ways to allow it:

- **Add each URL (safer).** While adding the server in Gemini, copy the callback URL from **Additional settings** into
  `ALLOWED_REDIRECT_URIS`.
- **Set `ALLOW_GEMINI` to `true`.** Nobody has to copy a URL. People still need an allowed Google account, but another
  Gemini user could send one of them a sign-in link. Approving it could give that other person access. Avoid this
  setting on servers whose tools change data or show private data.
