"""A small MCP server behind Google sign-in, used by every HTTP test."""

import os
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer

from altissimo.mcp_auth import AppInfo
from altissimo.mcp_auth import GoogleAuthConfig
from altissimo.mcp_auth import GoogleOAuthProvider
from altissimo.mcp_auth import create_http_app

DEMO_APP = AppInfo(app_id="demo", display_name="Demo")


def make_server(auth: AuthSettings, provider: GoogleOAuthProvider) -> MCPServer:
    server = MCPServer(name="demo", auth=auth, auth_server_provider=provider)

    @server.tool()
    def whoami() -> dict[str, Any]:
        token = get_access_token()
        return {"subject": token.subject if token else None}

    return server


def make_app(
    *,
    host: str = "0.0.0.0",
    google_auth_config: GoogleAuthConfig | None = None,
    base_url: str | None = None,
    **provider_options: Any,
) -> Any:
    config = google_auth_config or GoogleAuthConfig.from_env(DEMO_APP, base_url=base_url, env=os.environ)
    provider = GoogleOAuthProvider(config, **provider_options)
    return create_http_app(make_server, provider, host=host, health={"ok": True, "name": "demo"})
