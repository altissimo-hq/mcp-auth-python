"""Minimal ready-to-deploy remote MCP server secured with ``altissimo-mcp-auth``."""

from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING, Any

from mcp.server.mcpserver import MCPServer

from altissimo.mcp_auth import MCPAuth, current_identity

if TYPE_CHECKING:
    from collections.abc import Mapping

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("hello_world_mcp")


def create_app(env: Mapping[str, str] | None = None) -> Any:
    """Build the ASGI app from ``MCP_*`` environment variables."""
    source = os.environ if env is None else env
    auth = MCPAuth.from_env(prefix="MCP_", env=source, server_name=source.get("MCP_SERVER_NAME", "Hello World MCP"))
    logger.info("Configured upstream OAuth callback URL: %s", auth.upstream_redirect_uri)

    server = MCPServer(name="hello-world", **auth.server_kwargs())

    @server.tool()
    def hello_world(greeting: str = "Hello") -> dict[str, Any]:
        """Return a greeting with the authenticated caller's verified identity."""
        ident = current_identity()
        return {
            "message": f"{greeting}, {ident.email or ident.subject}!",
            "provider": ident.provider,
            "subject": ident.subject,
            "email": ident.email,
            "email_verified": ident.email_verified,
            "domain": ident.domain,
        }

    host = source.get("HOST", "0.0.0.0")
    return auth.build_http_app(server, host=host, health={"ok": True, "service": "hello-world-mcp"})


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "0.0.0.0")
    uvicorn.run(create_app(), host=host, port=port)
