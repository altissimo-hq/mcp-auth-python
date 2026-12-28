"""OAuth 2.1 authentication layer for remote Streamable HTTP MCP servers."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

from altissimo.mcp_auth.context import current_identity, get_current_identity
from altissimo.mcp_auth.crypto import email_log_id
from altissimo.mcp_auth.google import GoogleIdentityProvider
from altissimo.mcp_auth.http import wrap_asgi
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
    LOOPBACK,
    RedirectPreset,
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
    IdentityAccessDeniedError,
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
    __version__ = "0.0.0"

__all__ = [
    "ANTIGRAVITY",
    "CHATGPT",
    "CLAUDE",
    "DEFAULT_REDIRECT_PRESETS",
    "LOOPBACK",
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
    "IdentityAccessDeniedError",
    "IdentityProvider",
    "IdentityVerificationError",
    "InMemoryRefreshTokenStore",
    "MCPAuth",
    "OIDCIdentityProvider",
    "PolicyDecision",
    "PolicyUnavailableError",
    "PublicPaths",
    "RedirectPreset",
    "RefreshRotateResult",
    "RefreshTokenStore",
    "RefreshTokenStoreError",
    "StatelessRefreshTokenStore",
    "StaticClient",
    "TokenSizeError",
    "__version__",
    "current_identity",
    "email_log_id",
    "get_current_identity",
    "wrap_asgi",
]
