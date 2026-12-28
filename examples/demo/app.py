"""Live-testing demo MCP server wired for the ``gcp/mcp-demo`` Cloud Run deployment."""

from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver import MCPServer

from altissimo.mcp_auth import MCPAuth, current_identity

if TYPE_CHECKING:
    from collections.abc import Mapping

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("mcp_auth_demo")

_GEMINI_RELAY_PREFIX = "https://oauth-redirect.googleusercontent.com/r/"


def _is_truthy(raw: str | None) -> bool:
    return bool(raw and raw.strip().lower() in ("true", "1", "yes", "on"))


def create_app(env: Mapping[str, str] | None = None, **auth_overrides: Any) -> Any:
    """Build the ASGI app from ``DEMO_MCP_*`` environment variables."""
    source = os.environ if env is None else env

    # Demo-only opt-in: this server exposes only ``whoami`` and holds no business data, so
    # accepting Gemini's shared relay prefix is safe when explicitly requested via env.
    allow_gemini = _is_truthy(source.get("DEMO_MCP_ALLOW_GEMINI"))
    predicate = (lambda uri: uri.startswith(_GEMINI_RELAY_PREFIX)) if allow_gemini else None

    auth = MCPAuth.from_env(
        prefix="DEMO_MCP_",
        env=source,
        server_name=source.get("DEMO_MCP_SERVER_NAME", "Altissimo MCP Demo"),
        default_firestore_collection="demo_refresh_families",
        redirect_uri_predicate=predicate,
        **auth_overrides,
    )
    logger.info("Configured upstream OAuth callback URL: %s", auth.upstream_redirect_uri)

    server = MCPServer(name="mcp-demo", title=auth.server_name, **auth.server_kwargs())

    @server.tool()
    def whoami() -> dict[str, Any]:
        """Return the signed-in account and how this MCP client registered."""
        ident = current_identity()
        token = get_access_token()
        client_id = token.client_id if token is not None else ""
        if client_id.startswith("https://"):
            registration = "cimd"
            client_host = urlparse(client_id).hostname
        else:
            registration = "dcr"
            client_host = None
        return {
            "provider": ident.provider,
            "subject": ident.subject,
            "email": ident.email,
            "email_verified": ident.email_verified,
            "domain": ident.domain,
            "registration": registration,
            "client_host": client_host,
        }

    host = source.get("HOST", "0.0.0.0")
    return auth.build_http_app(server, host=host, health={"ok": True})


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "0.0.0.0")
    uvicorn.run(create_app(), host=host, port=port)
