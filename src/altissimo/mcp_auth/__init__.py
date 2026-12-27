"""Google sign-in (OAuth 2.1) for remote MCP servers."""

from altissimo.mcp_auth.http import create_http_app
from altissimo.mcp_auth.provider import AppInfo
from altissimo.mcp_auth.provider import FirestoreRefreshTokenStore
from altissimo.mcp_auth.provider import GoogleAuthConfig
from altissimo.mcp_auth.provider import GoogleOAuthProvider
from altissimo.mcp_auth.provider import InMemoryRefreshTokenStore
from altissimo.mcp_auth.provider import RefreshTokenStore
from altissimo.mcp_auth.provider import RefreshTokenStoreError
from altissimo.mcp_auth.provider import email_log_id

__version__ = "0.1.0"

__all__ = [
    "AppInfo",
    "FirestoreRefreshTokenStore",
    "GoogleAuthConfig",
    "GoogleOAuthProvider",
    "InMemoryRefreshTokenStore",
    "RefreshTokenStore",
    "RefreshTokenStoreError",
    "create_http_app",
    "email_log_id",
]
