"""OAuth 2.1 authentication layer for remote Streamable HTTP MCP servers."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

from altissimo.mcp_auth.context import current_identity, get_current_identity
from altissimo.mcp_auth.crypto import MIN_SIGNING_KEY_BYTES, email_log_id
from altissimo.mcp_auth.google import GoogleIdentityProvider
from altissimo.mcp_auth.http import OAuthCompatMiddleware, build_transport_security, wrap_asgi
from altissimo.mcp_auth.identity import IdentityProvider
from altissimo.mcp_auth.oidc import OIDCIdentityProvider
from altissimo.mcp_auth.policies import (
    AccessPolicy,
    AllOf,
    AllowAll,
    AllowDomains,
    AllowEmails,
    AnyOf,
    CallablePolicy,
)
from altissimo.mcp_auth.presets import (
    ANTIGRAVITY,
    CHATGPT,
    CLAUDE,
    DEFAULT_REDIRECT_PRESETS,
    GOOGLE,
    LOOPBACK,
    WEB_IDES,
    RedirectPolicy,
    RedirectPreset,
    is_allowed_redirect_uri,
)
from altissimo.mcp_auth.server import MCPAuth
from altissimo.mcp_auth.stores import (
    FirestoreRefreshTokenStore,
    InMemoryRefreshTokenStore,
    RefreshTokenStore,
    StatelessRefreshTokenStore,
)
from altissimo.mcp_auth.types import (
    AuthEvent,
    FamilyAlreadyExistsError,
    Identity,
    IdentityVerificationError,
    PolicyDecision,
    PolicyUnavailableError,
    PublicPaths,
    RefreshRotateResult,
    RefreshTokenStoreError,
    StaticClient,
    TokenSizeError,
)

try:
    __version__ = version("altissimo-mcp-auth")
except PackageNotFoundError:  # pragma: no cover
    __version__ = "0.1.0"

__all__ = [
    "ANTIGRAVITY",
    "CHATGPT",
    "CLAUDE",
    "DEFAULT_REDIRECT_PRESETS",
    "GOOGLE",
    "LOOPBACK",
    "MIN_SIGNING_KEY_BYTES",
    "WEB_IDES",
    "AccessPolicy",
    "AllOf",
    "AllowAll",
    "AllowDomains",
    "AllowEmails",
    "AnyOf",
    "AuthEvent",
    "CallablePolicy",
    "FamilyAlreadyExistsError",
    "FirestoreRefreshTokenStore",
    "GoogleIdentityProvider",
    "Identity",
    "IdentityProvider",
    "IdentityVerificationError",
    "InMemoryRefreshTokenStore",
    "MCPAuth",
    "OAuthCompatMiddleware",
    "OIDCIdentityProvider",
    "PolicyDecision",
    "PolicyUnavailableError",
    "PublicPaths",
    "RedirectPolicy",
    "RedirectPreset",
    "RefreshRotateResult",
    "RefreshTokenStore",
    "RefreshTokenStoreError",
    "StatelessRefreshTokenStore",
    "StaticClient",
    "TokenSizeError",
    "__version__",
    "build_transport_security",
    "current_identity",
    "email_log_id",
    "get_current_identity",
    "is_allowed_redirect_uri",
    "wrap_asgi",
]
