"""ASGI wiring that puts Google sign-in in front of an MCP server."""

import json
from collections.abc import Callable
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse

from altissimo.mcp_auth.provider import CONSENT_PATH
from altissimo.mcp_auth.provider import GOOGLE_CALLBACK_PATH
from altissimo.mcp_auth.provider import GoogleOAuthProvider
from altissimo.mcp_auth.provider import OAuthCompatMiddleware
from altissimo.mcp_auth.provider import RefreshTokenStoreError
from altissimo.mcp_auth.provider import build_auth_settings

MCP_PATH = "/mcp"
HEALTH_PATH = "/health"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

ServerFactory = Callable[[AuthSettings, GoogleOAuthProvider], MCPServer]


def is_loopback_host(host: str) -> bool:
    """Return True if ``host`` is a loopback bind address."""
    return host.strip().lower().strip("[]") in _LOOPBACK_HOSTS


def build_transport_security(*, host: str, base_url: str) -> TransportSecuritySettings:
    """Allow only the ``Host`` and ``Origin`` of ``base_url``, plus loopback when bound to loopback."""
    parsed = urlsplit(base_url)
    allowed_hosts = [parsed.netloc]
    if parsed.port is None:
        allowed_hosts.append(f"{parsed.netloc}:*")
    allowed_origins = [f"{parsed.scheme}://{parsed.netloc}"]

    if is_loopback_host(host):
        allowed_hosts += ["127.0.0.1:*", "localhost:*", "[::1]:*"]
        allowed_origins += ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(dict.fromkeys(allowed_hosts)),
        allowed_origins=list(dict.fromkeys(allowed_origins)),
    )


class _HealthMiddleware:
    """Answer ``GET /health`` before ``Host`` validation, so platform probes can reach it."""

    def __init__(self, app: Any, payload: Mapping[str, Any]) -> None:
        self.app = app
        self.body = json.dumps(dict(payload)).encode("utf-8")

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        method = scope.get("method", "GET").upper()
        if scope["type"] != "http" or scope.get("path") != HEALTH_PATH or method not in ("GET", "HEAD"):
            await self.app(scope, receive, send)
            return
        body = b"" if method == "HEAD" else self.body
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        await send({"type": "http.response.body", "body": body})


async def _handle_refresh_store_error(_request: Any, _exc: Exception) -> JSONResponse:
    return JSONResponse(
        {
            "error": "temporarily_unavailable",
            "error_description": "Refresh token store is temporarily unavailable",
        },
        status_code=503,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def create_http_app(
    create_server: ServerFactory,
    provider: GoogleOAuthProvider,
    *,
    host: str = "127.0.0.1",
    health: Mapping[str, Any] | None = None,
) -> Any:
    """Build a stateless Streamable HTTP ASGI app with ``/mcp`` behind Google sign-in.

    Args:
        create_server: Called with the auth settings and provider. Must pass them to
            ``MCPServer`` as ``auth`` and ``auth_server_provider``.
        provider: The configured sign-in provider.
        host: Address the server binds to. Loopback addresses also accept local ``Host`` headers.
        health: JSON body for the unauthenticated ``GET /health``. Defaults to ``{"ok": true}``.
    """
    config = provider.config
    mcp = create_server(build_auth_settings(config), provider)
    mcp.custom_route(CONSENT_PATH, methods=["GET", "POST"])(provider.handle_consent)
    mcp.custom_route(GOOGLE_CALLBACK_PATH, methods=["GET"])(provider.handle_google_callback)
    inner = mcp.streamable_http_app(
        streamable_http_path=MCP_PATH,
        stateless_http=True,
        transport_security=build_transport_security(host=host, base_url=config.base_url),
        host=host,
    )
    inner.add_exception_handler(RefreshTokenStoreError, _handle_refresh_store_error)
    return _HealthMiddleware(OAuthCompatMiddleware(inner, provider), health if health is not None else {"ok": True})
