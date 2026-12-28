"""Upstream ``IdentityProvider`` protocol and PKCE helpers."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from altissimo.mcp_auth.types import Identity

_PROVIDER_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")


def validate_provider_name(name: str) -> str:
    """Validate that an ``IdentityProvider.name`` is a safe URL path segment."""
    if not isinstance(name, str) or not _PROVIDER_NAME_RE.match(name):
        raise ValueError(
            f"Invalid IdentityProvider.name {name!r}: must start with a lowercase letter or digit "
            "and contain only lowercase letters, digits, hyphens, and underscores (max 40 chars)"
        )
    return name


def generate_pkce_pair() -> tuple[str, str]:
    """Generate an RFC 7636 PKCE ``(code_verifier, code_challenge)`` pair using ``S256``."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


class IdentityProvider(Protocol):
    """Async protocol for upstream authentication backends (Google, OIDC, GitHub, etc.).

    Implementations handle only upstream sign-in URL construction and code exchange;
    the core OAuth 2.1 authorization server handles DCR, CIMD, consent, PKCE, and tokens.
    The callback route is derived automatically as ``/oauth/<provider.name>/callback``.
    """

    @property
    def name(self) -> str:
        """Short URL-safe provider slug used in ``/oauth/<name>/callback``."""
        ...

    async def build_authorize_url(
        self,
        *,
        state: str,
        redirect_uri: str,
        code_challenge: str | None = None,
        nonce: str | None = None,
    ) -> str:
        """Build the upstream authorization URL to redirect the user's browser to."""
        ...

    async def exchange_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
        nonce: str | None = None,
    ) -> Identity:
        """Exchange the upstream authorization code for a verified ``Identity``."""
        ...
