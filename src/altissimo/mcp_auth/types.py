"""Core data models and exception types for ``altissimo.mcp_auth``."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal, TypeVar

from altissimo.mcp_auth.presets import validate_redirect_uri_structure

T = TypeVar("T")

SyncRunner = Callable[..., Any]
ConsentMode = Literal["always", "auto", "never"]
RefreshRotateOutcome = Literal["ok", "reused", "unknown"]
TokenAuthMethod = Literal["none", "client_secret_post", "client_secret_basic"]
AuthEventType = Literal[
    "sign_in_allowed",
    "sign_in_denied",
    "token_refreshed",
    "refresh_reuse_detected",
    "session_cap_exceeded",
    "client_registered",
    "consent_denied",
]

_EMPTY_MAP: Mapping[str, Any] = MappingProxyType({})


class PolicyUnavailableError(RuntimeError):
    """Raised by an ``AccessPolicy`` when its authorization backend is temporarily unavailable."""


class RefreshTokenStoreError(RuntimeError):
    """Raised when a refresh token persistence backend fails."""


class FamilyAlreadyExistsError(RefreshTokenStoreError):
    """Raised when creating a refresh token family whose ID already exists."""


class IdentityVerificationError(RuntimeError):
    """Raised when an upstream ``IdentityProvider`` cannot verify or exchange a login."""


class IdentityAccessDeniedError(IdentityVerificationError):
    """Raised by an ``IdentityProvider`` when a login is denied and should redirect with ``access_denied``."""


class TokenSizeError(ValueError):
    """Raised when an encoded JWT exceeds the library's hard size limit."""


@dataclass(frozen=True)
class Identity:
    """Normalized, provider-agnostic caller identity.

    Args:
        provider: Upstream provider name (for example ``"google"`` or ``"oidc"``).
        subject: Immutable upstream account identifier (``sub``).
        email: Caller email address, normalized to stripped lowercase or ``None``.
        email_verified: ``True`` only when the upstream provider explicitly verified ``email``.
        name: Optional display name.
        domain: Optional hosted domain (for example Google Workspace ``hd``).
        claims: Read-only mapping of additional claims (provider claims on sign-in, or
            policy-enriched ``extra_claims`` inside tool handlers).
    """

    provider: str
    subject: str
    email: str | None = None
    email_verified: bool = False
    name: str | None = None
    domain: str | None = None
    claims: Mapping[str, Any] = field(default_factory=lambda: _EMPTY_MAP)

    def __post_init__(self) -> None:
        if not isinstance(self.provider, str) or not self.provider.strip():
            raise ValueError("Identity.provider must be a non-empty string")
        if not isinstance(self.subject, str) or not self.subject.strip():
            raise ValueError("Identity.subject must be a non-empty string")
        object.__setattr__(self, "provider", self.provider.strip())
        object.__setattr__(self, "subject", self.subject.strip())

        if self.email is None:
            normalized_email: str | None = None
        elif isinstance(self.email, str):
            stripped = self.email.strip().lower()
            normalized_email = stripped or None
        else:
            raise ValueError("Identity.email must be a string or None")
        object.__setattr__(self, "email", normalized_email)

        object.__setattr__(self, "email_verified", self.email_verified is True)

        if self.name is not None:
            cleaned_name = self.name.strip() if isinstance(self.name, str) else ""
            object.__setattr__(self, "name", cleaned_name or None)

        if self.domain is not None:
            cleaned_domain = self.domain.strip().lower() if isinstance(self.domain, str) else ""
            object.__setattr__(self, "domain", cleaned_domain or None)

        object.__setattr__(self, "claims", MappingProxyType(dict(self.claims)))


@dataclass(frozen=True)
class PolicyDecision:
    """Authorization outcome returned by an ``AccessPolicy``.

    Args:
        allowed: Whether the identity is permitted.
        reason: Optional user-facing denial message sent to the OAuth client as ``error_description``
            (on the ``access_denied`` sign-in redirect and ``invalid_grant`` refresh response) and
            potentially displayed to the person signing in. Write it for the end user and log any
            internal cause separately; leave ``None`` to use the server's default message.
        scopes: Optional scope subset granted to this caller; intersected with requested scopes.
            ``None`` leaves requested scopes unchanged.
        extra_claims: Optional small JSON-serializable claims added to issued access tokens
            (recomputed on every refresh, never carried forward from previous tokens).
    """

    allowed: bool
    reason: str | None = None
    scopes: tuple[str, ...] | None = None
    extra_claims: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.scopes is not None:
            object.__setattr__(self, "scopes", tuple(dict.fromkeys(s for s in self.scopes if s)))
        if self.extra_claims is not None:
            object.__setattr__(self, "extra_claims", MappingProxyType(dict(self.extra_claims)))


@dataclass(frozen=True)
class RefreshRotateResult:
    """Result of an atomic refresh-token rotation attempt."""

    outcome: RefreshRotateOutcome
    active_jti: str | None = None


@dataclass(frozen=True)
class StaticClient:
    """Operator-configured static OAuth client resolved before CIMD and DCR.

    Args:
        client_id: Arbitrary opaque client identifier. Matched before CIMD/DCR even if it
            starts with ``https://``.
        redirect_uris: Allowed callback URLs for this client (subject to structural URL safety checks).
        client_name: Human-readable display name shown on the consent screen.
        token_endpoint_auth_method: ``"none"``, ``"client_secret_post"``, or ``"client_secret_basic"``.
        client_secret: Required for confidential clients; must be ``None`` for ``"none"`` clients.
        grant_types: Permitted OAuth grant types.
        response_types: Permitted OAuth response types.
        scope: Optional space-separated scope string.
    """

    client_id: str
    redirect_uris: Sequence[str]
    client_name: str = ""
    token_endpoint_auth_method: TokenAuthMethod = "none"
    client_secret: str | None = None
    grant_types: Sequence[str] = ("authorization_code", "refresh_token")
    response_types: Sequence[str] = ("code",)
    scope: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.client_id, str) or not self.client_id.strip():
            raise ValueError("StaticClient.client_id must be a non-empty string")
        object.__setattr__(self, "client_id", self.client_id.strip())

        if isinstance(self.redirect_uris, str) or not self.redirect_uris:
            raise ValueError("StaticClient.redirect_uris must be a non-empty sequence of URLs")
        validated_uris = tuple(validate_redirect_uri_structure(uri) for uri in self.redirect_uris)
        object.__setattr__(self, "redirect_uris", validated_uris)

        if self.token_endpoint_auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            raise ValueError(f"Unsupported token_endpoint_auth_method: {self.token_endpoint_auth_method!r}")
        if self.token_endpoint_auth_method == "none":
            if self.client_secret is not None:
                raise ValueError("Public StaticClient (auth_method='none') must not set client_secret")
        else:
            if not isinstance(self.client_secret, str) or not self.client_secret:
                raise ValueError("Confidential StaticClient requires a non-empty client_secret")

        object.__setattr__(self, "grant_types", tuple(self.grant_types))
        object.__setattr__(self, "response_types", tuple(self.response_types))
        if "authorization_code" not in self.grant_types:
            raise ValueError("StaticClient.grant_types must include 'authorization_code'")
        if "code" not in self.response_types:
            raise ValueError("StaticClient.response_types must include 'code'")


@dataclass(frozen=True)
class PublicPaths:
    """Structured OAuth and MCP public routes for proxy or IAP bypass configuration.

    Args:
        exact: Exact HTTP paths that must bypass an outer auth proxy (for example ``/mcp``,
            ``/authorize``, ``/token``, ``/register``, ``/revoke``).
        prefixes: Path prefixes that must bypass an outer auth proxy (for example ``/mcp/``,
            ``/.well-known/oauth-``, ``/oauth/``).
    """

    exact: tuple[str, ...]
    prefixes: tuple[str, ...]


@dataclass(frozen=True)
class AuthEvent:
    """Secret-free structured audit event emitted to the ``on_event`` callback."""

    type: AuthEventType
    timestamp: float
    provider: str | None = None
    client_id: str | None = None
    email_hash: str | None = None
    subject: str | None = None
    reason: str | None = None
    redirect_host: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=lambda: _EMPTY_MAP)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))


EventCallback = Callable[[AuthEvent], Awaitable[None] | None]
