"""Request-scoped caller identity accessors for MCP tool handlers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from pydantic import PrivateAttr

if TYPE_CHECKING:
    from altissimo.mcp_auth.types import Identity


class MCPAccessToken(AccessToken):
    """Internal ``AccessToken`` carrying the verified ``Identity`` for ``current_identity()``."""

    _identity: Identity | None = PrivateAttr(default=None)


def get_current_identity() -> Identity | None:
    """Return the verified ``Identity`` for the active MCP request, or ``None`` outside one."""
    token = get_access_token()
    if isinstance(token, MCPAccessToken):
        return token._identity
    return None


def current_identity() -> Identity:
    """Return the verified ``Identity`` for the active MCP request.

    Works in ``async def`` tools, synchronous ``def`` tools (executed on worker threads),
    and ``asgiref.sync.sync_to_async`` wrappers.

    Raises:
        LookupError: if called outside an authenticated MCP request.
    """
    identity = get_current_identity()
    if identity is None:
        raise LookupError("No authenticated MCP identity is available in the current context")
    return identity
