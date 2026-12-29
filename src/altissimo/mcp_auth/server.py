"""Core ``MCPAuth`` facade wiring configuration, OAuth provider, routes, and ASGI middleware."""

from __future__ import annotations

import inspect
import logging
import os
import re
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse
from weakref import WeakSet

import anyio
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import ProtectedResourceMetadata
from starlette.responses import JSONResponse, Response

from altissimo.mcp_auth.cimd import CIMDMetadataFetcher, HostResolver, validate_cimd_allowed_host
from altissimo.mcp_auth.config import (
    AUTH_CODE_TTL_SECONDS,
    CONSENT_PATH,
    DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
    DEFAULT_MAX_SESSION_DAYS,
    DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
    MAX_ACCESS_TOKEN_TTL_SECONDS,
    MAX_REFRESH_GRACE_SECONDS,
    MAX_REFRESH_TOKEN_TTL_SECONDS,
    MIN_ACCESS_TOKEN_TTL_SECONDS,
    MIN_REFRESH_GRACE_SECONDS,
    MIN_REFRESH_TOKEN_TTL_SECONDS,
    ROOT_PRM_PATH,
    START_PATH,
    STATE_TTL_SECONDS,
    build_mcp_auth_from_env,
    format_resource_server_url,
    normalize_base_url,
    normalize_mcp_path,
    normalize_resource_url,
    validate_int_bound,
)
from altissimo.mcp_auth.crypto import KeyRing
from altissimo.mcp_auth.http import (
    MCP_PATH,
    HealthMiddleware,
    OAuthCompatMiddleware,
    ServiceUnavailableMiddleware,
    build_public_paths,
    build_transport_security,
    matches_public_paths,
    wrap_asgi,
)
from altissimo.mcp_auth.identity import IdentityProvider, validate_provider_name
from altissimo.mcp_auth.policies import _CURRENT_SYNC_RUNNER, AccessPolicy, _run_sync, normalize_policy_result
from altissimo.mcp_auth.presets import DEFAULT_REDIRECT_PRESETS, RedirectPolicy, RedirectPreset
from altissimo.mcp_auth.provider import _OAuthServerProvider
from altissimo.mcp_auth.routes import (
    handle_callback as _handle_callback,
)
from altissimo.mcp_auth.routes import (
    handle_consent as _handle_consent,
)
from altissimo.mcp_auth.routes import (
    handle_consent_get as _handle_consent_get,
)
from altissimo.mcp_auth.routes import (
    handle_consent_post as _handle_consent_post,
)
from altissimo.mcp_auth.routes import (
    handle_start as _handle_start,
)
from altissimo.mcp_auth.stores import (
    DEFAULT_FIRESTORE_COLLECTION,
    REFRESH_REUSE_GRACE_SECONDS,
    InMemoryRefreshTokenStore,
    RefreshTokenStore,
    StatelessRefreshTokenStore,
)
from altissimo.mcp_auth.types import (
    AuthEvent,
    AuthEventType,
    ConsentMode,
    EventCallback,
    Identity,
    PolicyDecision,
    PolicyUnavailableError,
    PublicPaths,
    RefreshTokenStoreError,
    StaticClient,
    SyncRunner,
    TokenSizeError,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    import httpx
    from mcp.server.auth.provider import (
        AccessToken,
        AuthorizationCode,
        OAuthAuthorizationServerProvider,
        RefreshToken,
    )
    from mcp.server.mcpserver import MCPServer
    from mcp.server.transport_security import TransportSecuritySettings
    from starlette.requests import Request as StarletteRequest
    from starlette.types import ASGIApp

logger = logging.getLogger("altissimo.mcp_auth")

_COOKIE_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")

__all__ = [
    "AUTH_CODE_TTL_SECONDS",
    "CONSENT_PATH",
    "DEFAULT_ACCESS_TOKEN_TTL_SECONDS",
    "DEFAULT_MAX_SESSION_DAYS",
    "DEFAULT_REFRESH_TOKEN_TTL_SECONDS",
    "ROOT_PRM_PATH",
    "START_PATH",
    "STATE_TTL_SECONDS",
    "MCPAuth",
    "normalize_base_url",
    "normalize_resource_url",
]


async def _handle_service_unavailable(_request: Any, _exc: Exception) -> JSONResponse:
    return JSONResponse(
        {
            "error": "temporarily_unavailable",
            "error_description": "Authentication backend is temporarily unavailable; retry shortly",
        },
        status_code=503,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


async def _handle_token_size_error(_request: Any, _exc: Exception) -> JSONResponse:
    return JSONResponse(
        {
            "error": "server_error",
            "error_description": "Access token exceeds maximum size; keep PolicyDecision.extra_claims small",
        },
        status_code=500,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


async def _default_sync_runner(fn: Callable[[], Any]) -> Any:
    return await anyio.to_thread.run_sync(fn)


class MCPAuth:
    """Drop-in OAuth 2.1 authentication layer for remote Streamable HTTP MCP servers.

    Args:
        base_url: Public origin of this MCP server (``https://host[:port]``, or loopback ``http://``).
            Must not include a path prefix.
        signing_keys: Signing secret (>=32 UTF-8 bytes) or sequence of secrets for zero-downtime
            rotation (first key signs with ``kid`` header; all keys verify).
        identity_provider: Upstream authentication backend (``GoogleIdentityProvider``,
            ``OIDCIdentityProvider``, or any ``IdentityProvider``).
        policy: Authorization policy (``AllowEmails``, ``AllowDomains``, ``AllowAll``,
            ``CallablePolicy``, or combinators).
        refresh_store: Persistent ``RefreshTokenStore``. Defaults to ``InMemoryRefreshTokenStore``
            only on loopback ``base_url``; required explicitly for HTTPS / Cloud Run deployments.
        server_name: Display name shown on consent and error pages.
        scopes: MCP server scopes advertised in PRM and 401/403 challenges (decoupled from upstream IdP scopes).
        required_scopes: Scopes required on every Bearer token (defaults to ``scopes`` when set).
        mcp_path: Streamable HTTP endpoint path (defaults to ``"/mcp"``).
        consent_screen: ``"always"`` (default), ``"auto"`` (skip only for ``static_clients``), or ``"never"``.
        allow_unconsented_dynamic_clients: Explicit opt-in required to use ``consent_screen="never"``
            when CIMD or DCR is enabled.
        allow_ephemeral_refresh_store: Explicit opt-in required to use ``InMemoryRefreshTokenStore``
            when ``K_SERVICE`` (Cloud Run) is set.
        cookie_prefix: Cookie namespace prefix (defaults to ``"mcp_auth"`` -> ``__Host-mcp_auth_consent``).
        redirect_presets: Composable built-in redirect presets (defaults to Claude + ChatGPT + Antigravity + loopback).
        allowed_redirect_uris: Extra exact callback URLs (for example per-user Gemini relay URLs).
        extra_redirect_prefixes: Extra callback URL path prefixes.
        redirect_uri_predicate: Optional custom redirect URI matcher (structural safety checks still enforced).
        static_clients: Operator-configured static OAuth clients resolved before CIMD/DCR.
        cimd_enabled: Enable Client ID Metadata Documents (default ``True``).
        dcr_enabled: Enable Dynamic Client Registration at ``POST /register`` (default ``True``).
        cimd_allowed_hosts: Optional hostname allowlist restricting CIMD metadata fetches.
        cimd_resolver: Optional injectable async/sync DNS resolver for CIMD testing.
        cimd_transport: Optional injectable ``httpx.AsyncBaseTransport`` for CIMD testing.
        cimd_clock: Optional injectable monotonic clock for CIMD cache testing.
        access_token_ttl: Access token lifetime in seconds (60-86400, default 3600).
        refresh_token_ttl: Refresh token lifetime in seconds (300-7776000, default 2592000).
        refresh_grace_seconds: Reuse grace window for concurrent refreshes (0-300, default 60).
        max_session_days: Absolute session cap across refreshes in days (>=1, default 90).
        sync_runner: Executor for synchronous ``CallablePolicy`` and ``on_event`` callables
            (defaults to ``anyio.to_thread.run_sync``). Accepts either an awaitable runner
            ``(fn) -> awaitable`` or a wrapper factory such as ``asgiref.sync.sync_to_async``.
        on_event: Optional structured secret-free audit event callback.
        error_page_support_text: Optional extra support text rendered on browser error pages.
        clock: Optional epoch clock ``() -> float`` for deterministic tests.
    """

    def __init__(
        self,
        *,
        base_url: str,
        signing_keys: str | Sequence[str],
        identity_provider: IdentityProvider,
        policy: AccessPolicy,
        refresh_store: RefreshTokenStore | None = None,
        server_name: str = "MCP Server",
        scopes: Sequence[str] = (),
        required_scopes: Sequence[str] | None = None,
        mcp_path: str = MCP_PATH,
        consent_screen: ConsentMode = "always",
        allow_unconsented_dynamic_clients: bool = False,
        allow_ephemeral_refresh_store: bool = False,
        cookie_prefix: str = "mcp_auth",
        redirect_presets: RedirectPreset = DEFAULT_REDIRECT_PRESETS,
        allowed_redirect_uris: Sequence[str] = (),
        extra_redirect_prefixes: Sequence[str] = (),
        redirect_uri_predicate: Callable[[str], bool] | None = None,
        static_clients: Sequence[StaticClient] = (),
        cimd_enabled: bool = True,
        dcr_enabled: bool = True,
        cimd_allowed_hosts: Sequence[str] = (),
        cimd_resolver: HostResolver | None = None,
        cimd_transport: httpx.AsyncBaseTransport | None = None,
        cimd_clock: Callable[[], float] | None = None,
        access_token_ttl: int = DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
        refresh_token_ttl: int = DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
        refresh_grace_seconds: int | None = None,
        max_session_days: int = DEFAULT_MAX_SESSION_DAYS,
        sync_runner: SyncRunner | None = None,
        on_event: EventCallback | None = None,
        error_page_support_text: str | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.base_url = normalize_base_url(base_url)
        self.mcp_path = normalize_mcp_path(mcp_path)
        self._clock = clock or time.time
        self.keyring = KeyRing(signing_keys, clock=self._clock)
        self.identity_provider = identity_provider
        self._provider_slug = validate_provider_name(identity_provider.name)
        self.policy = policy

        if not isinstance(server_name, str) or not server_name.strip():
            raise ValueError("server_name must be a non-empty string")
        self.server_name = server_name.strip()

        if not _COOKIE_PREFIX_RE.match(cookie_prefix):
            raise ValueError(f"Invalid cookie_prefix {cookie_prefix!r}: use lowercase letters, digits, and underscores")
        self.cookie_prefix = cookie_prefix

        self.scopes: tuple[str, ...] = tuple(dict.fromkeys(s.strip() for s in scopes if s and s.strip()))
        if required_scopes is None:
            self.required_scopes: tuple[str, ...] = self.scopes
        else:
            self.required_scopes = tuple(dict.fromkeys(s.strip() for s in required_scopes if s and s.strip()))

        self.access_token_ttl = validate_int_bound(
            access_token_ttl,
            min_val=MIN_ACCESS_TOKEN_TTL_SECONDS,
            max_val=MAX_ACCESS_TOKEN_TTL_SECONDS,
            name="access_token_ttl",
        )
        self.refresh_token_ttl = validate_int_bound(
            refresh_token_ttl,
            min_val=MIN_REFRESH_TOKEN_TTL_SECONDS,
            max_val=MAX_REFRESH_TOKEN_TTL_SECONDS,
            name="refresh_token_ttl",
        )
        validated_grace: int | None = None
        if refresh_grace_seconds is not None:
            validated_grace = validate_int_bound(
                refresh_grace_seconds,
                min_val=MIN_REFRESH_GRACE_SECONDS,
                max_val=MAX_REFRESH_GRACE_SECONDS,
                name="refresh_grace_seconds",
            )
        self.max_session_days = validate_int_bound(max_session_days, min_val=1, max_val=None, name="max_session_days")
        self.max_session_ttl_seconds = self.max_session_days * 24 * 3600

        self.cimd_enabled = bool(cimd_enabled)
        self.dcr_enabled = bool(dcr_enabled)

        static_map: dict[str, StaticClient] = {}
        for client in static_clients:
            if client.client_id in static_map:
                raise ValueError(f"Duplicate StaticClient.client_id: {client.client_id!r}")
            static_map[client.client_id] = client
        self._static_clients_by_id: Mapping[str, StaticClient] = static_map

        if not self.cimd_enabled and not self.dcr_enabled and not self._static_clients_by_id:
            raise ValueError(
                "At least one client registration method must be enabled "
                "(enable cimd_enabled, enable dcr_enabled, or provide static_clients)."
            )

        if consent_screen not in ("always", "auto", "never"):
            raise ValueError(f"Invalid consent_screen {consent_screen!r}: expected 'always', 'auto', or 'never'")
        if consent_screen == "never" and (self.cimd_enabled or self.dcr_enabled):
            if not allow_unconsented_dynamic_clients:
                raise ValueError(
                    "consent_screen='never' is not permitted when CIMD or DCR is enabled without "
                    "explicitly setting allow_unconsented_dynamic_clients=True (mitigates OAuth confused deputy)."
                )
            logger.warning(
                "consent_screen='never' enabled with dynamic clients (CIMD/DCR); users will not see a "
                "per-client approval prompt before sign-in (OAuth confused-deputy risk)."
            )
        self.consent_screen: ConsentMode = consent_screen
        self._allow_unconsented_dynamic_clients = bool(allow_unconsented_dynamic_clients)

        self.redirect_policy = RedirectPolicy(
            presets=redirect_presets,
            allowed_redirect_uris=allowed_redirect_uris,
            extra_redirect_prefixes=extra_redirect_prefixes,
            predicate=redirect_uri_predicate,
        )

        validated_cimd_hosts = frozenset(validate_cimd_allowed_host(h) for h in cimd_allowed_hosts)
        self.cimd_allowed_hosts = validated_cimd_hosts
        self._cimd_fetcher = CIMDMetadataFetcher(
            allowed_hosts=validated_cimd_hosts,
            resolver=cimd_resolver,
            transport=cimd_transport,
            clock=cimd_clock,
        )

        on_cloud_run = bool(os.environ.get("K_SERVICE", "").strip())
        if refresh_store is None:
            if self.is_https or on_cloud_run:
                raise ValueError(
                    "An explicit refresh_store is required for HTTPS or Cloud Run deployments "
                    "(configure FirestoreRefreshTokenStore / 'firestore', a custom RefreshTokenStore, "
                    "or StatelessRefreshTokenStore(allow_stateless_public_refresh=True) / 'stateless')."
                )
            self.refresh_grace_seconds = REFRESH_REUSE_GRACE_SECONDS if validated_grace is None else validated_grace
            self.refresh_store: RefreshTokenStore = InMemoryRefreshTokenStore(
                clock=self._clock,
                reuse_grace_seconds=self.refresh_grace_seconds,
            )
        else:
            if (
                on_cloud_run
                and isinstance(refresh_store, InMemoryRefreshTokenStore)
                and not allow_ephemeral_refresh_store
            ):
                raise ValueError(
                    "InMemoryRefreshTokenStore is not permitted on Cloud Run (K_SERVICE is set) unless "
                    "allow_ephemeral_refresh_store=True is explicitly set; use FirestoreRefreshTokenStore "
                    "('firestore') or StatelessRefreshTokenStore ('stateless') instead."
                )
            if validated_grace is not None and not isinstance(refresh_store, StatelessRefreshTokenStore):
                store_grace = getattr(refresh_store, "reuse_grace_seconds", None)
                if store_grace != validated_grace:
                    raise ValueError(
                        "refresh_grace_seconds does not match the explicit refresh_store's reuse_grace_seconds; "
                        "configure reuse_grace_seconds directly on the refresh_store instead"
                    )
            raw_store_grace = getattr(refresh_store, "reuse_grace_seconds", None)
            self.refresh_grace_seconds = (
                raw_store_grace
                if isinstance(raw_store_grace, int) and not isinstance(raw_store_grace, bool)
                else (REFRESH_REUSE_GRACE_SECONDS if validated_grace is None else validated_grace)
            )
            self.refresh_store = refresh_store

        has_public_clients = (
            self.cimd_enabled
            or self.dcr_enabled
            or any(c.token_endpoint_auth_method == "none" for c in self._static_clients_by_id.values())
        )
        if isinstance(self.refresh_store, StatelessRefreshTokenStore) and has_public_clients:
            if not self.refresh_store.allow_stateless_public_refresh:
                raise ValueError(
                    "StatelessRefreshTokenStore cannot be used with public OAuth clients (OAuth 2.1 §4.3.1 "
                    "requires refresh-token rotation with reuse detection). Use a stateful RefreshTokenStore "
                    "(such as FirestoreRefreshTokenStore), or pass "
                    "StatelessRefreshTokenStore(allow_stateless_public_refresh=True) to explicitly opt in."
                )
            logger.warning(
                "Using StatelessRefreshTokenStore with public clients enabled (allow_stateless_public_refresh=True): "
                "OAuth 2.1 §4.3.1 refresh-token reuse detection and RFC 7009 /revoke are disabled."
            )

        self.sync_runner: SyncRunner = sync_runner if sync_runner is not None else _default_sync_runner
        self.on_event = on_event
        self.error_page_support_text = error_page_support_text
        self._registered_servers: WeakSet[MCPServer] = WeakSet()
        self._provider = _OAuthServerProvider(self)

    @property
    def is_https(self) -> bool:
        """Return True if ``base_url`` uses ``https://``."""
        return urlparse(self.base_url).scheme == "https"

    @property
    def is_stateless_refresh(self) -> bool:
        """Return True when backed by ``StatelessRefreshTokenStore``."""
        return isinstance(self.refresh_store, StatelessRefreshTokenStore)

    @property
    def revocation_enabled(self) -> bool:
        """Return True when RFC 7009 ``POST /revoke`` is enabled (stateful refresh stores only)."""
        return not self.is_stateless_refresh

    @property
    def resource_server_url(self) -> str:
        """Canonical RFC 8707 resource URL for this MCP server."""
        return format_resource_server_url(self.base_url, self.mcp_path)

    @property
    def callback_path(self) -> str:
        """Upstream IdP callback path derived from ``identity_provider.name``."""
        return f"/oauth/{self._provider_slug}/callback"

    @property
    def upstream_redirect_uri(self) -> str:
        """Full callback URL to configure in the upstream identity provider."""
        return f"{self.base_url}{self.callback_path}"

    @property
    def provider(self) -> OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]:
        """Underlying MCP SDK ``OAuthAuthorizationServerProvider``."""
        return self._provider

    @property
    def consent_cookie_name(self) -> str:
        """Cookie name for the consent CSRF token (``__Host-`` on HTTPS, plain on loopback HTTP)."""
        name = f"{self.cookie_prefix}_consent"
        return f"__Host-{name}" if self.is_https else name

    @property
    def signin_cookie_name(self) -> str:
        """Cookie name binding the upstream sign-in state to the initiating browser."""
        name = f"{self.cookie_prefix}_signin"
        return f"__Host-{name}" if self.is_https else name

    def email_log_id(self, email: str | None) -> str:
        """Return the 12-character keyed HMAC log identifier for ``email`` using the primary signing key."""
        return self.keyring.email_log_id(email)

    def public_paths(self, mcp_path: str | None = None) -> PublicPaths:
        """Return structured exact paths and prefixes that must bypass an outer auth proxy or IAP."""
        path = normalize_mcp_path(mcp_path) if mcp_path is not None else self.mcp_path
        return build_public_paths(
            mcp_path=path,
            dcr_enabled=self.dcr_enabled,
            revocation_enabled=self.revocation_enabled,
        )

    def is_auth_or_mcp_path(self, path: str, mcp_path: str | None = None) -> bool:
        """Return True if ``path`` belongs to MCP or OAuth 2.1 endpoints."""
        return matches_public_paths(path, self.public_paths(mcp_path=mcp_path))

    def wrap_asgi(
        self,
        fallback_app: ASGIApp,
        mcp_app: ASGIApp | None,
        *,
        mcp_path: str | None = None,
    ) -> ASGIApp:
        """Route MCP/OAuth requests and ASGI lifespan to ``mcp_app`` and everything else to ``fallback_app``."""
        resolved_path = normalize_mcp_path(mcp_path) if mcp_path is not None else self.mcp_path
        paths = self.public_paths(mcp_path=resolved_path)
        return wrap_asgi(
            fallback_app,
            mcp_app,
            mcp_path=resolved_path,
            dcr_enabled=self.dcr_enabled,
            revocation_enabled=self.revocation_enabled,
            path_matcher=lambda p: matches_public_paths(p, paths),
        )

    def build_auth_settings(self, *, mcp_path: str | None = None) -> AuthSettings:
        """Build MCP SDK ``AuthSettings`` for this server."""
        resolved_path = normalize_mcp_path(mcp_path) if mcp_path is not None else self.mcp_path
        resource_url = format_resource_server_url(self.base_url, resolved_path)
        valid_scopes = list(self.scopes) if self.scopes else None
        return AuthSettings.model_validate(
            {
                "issuer_url": self.base_url,
                "resource_server_url": resource_url,
                "validate_token_resource": True,
                "scopes_supported": list(self.scopes) if self.scopes else None,
                "required_scopes": list(self.required_scopes) if self.required_scopes else None,
                "client_registration_options": ClientRegistrationOptions(
                    enabled=self.dcr_enabled,
                    valid_scopes=valid_scopes,
                    default_scopes=valid_scopes,
                ),
                "revocation_options": RevocationOptions(enabled=self.revocation_enabled),
            }
        )

    def server_kwargs(self, *, mcp_path: str | None = None) -> dict[str, Any]:
        """Return ``{"auth": AuthSettings, "auth_server_provider": provider}`` to unpack into ``MCPServer(...)``."""
        return {
            "auth": self.build_auth_settings(mcp_path=mcp_path),
            "auth_server_provider": self._provider,
        }

    def register_routes(self, server: MCPServer, *, mcp_path: str | None = None) -> None:
        """Register consent, upstream callback, and root RFC 9728 PRM routes on ``server`` (idempotent)."""
        if server in self._registered_servers:
            return
        self._registered_servers.add(server)
        resolved_path = normalize_mcp_path(mcp_path) if mcp_path is not None else self.mcp_path
        server.custom_route(CONSENT_PATH, methods=["GET", "POST"])(self.handle_consent)
        server.custom_route(START_PATH, methods=["GET"])(self.handle_start)
        server.custom_route(self.callback_path, methods=["GET"])(self.handle_callback)

        if resolved_path != "/":
            resource_url = format_resource_server_url(self.base_url, resolved_path)
            prm = ProtectedResourceMetadata.model_validate(
                {
                    "resource": resource_url,
                    "resource_name": self.server_name,
                    "authorization_servers": [self.base_url],
                    "scopes_supported": list(self.scopes) if self.scopes else None,
                }
            )
            prm_payload = prm.model_dump(exclude_none=True, mode="json")

            async def _handle_root_prm(request: StarletteRequest) -> Response:
                cors_headers = {
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "GET, OPTIONS",
                    "Access-Control-Allow-Headers": "MCP-Protocol-Version",
                }
                if request.method.upper() == "OPTIONS":
                    return Response(status_code=200, headers=cors_headers)
                return JSONResponse(prm_payload, status_code=200, headers=cors_headers)

            server.custom_route(ROOT_PRM_PATH, methods=["GET", "OPTIONS"])(_handle_root_prm)

    def build_http_app(
        self,
        server: MCPServer,
        *,
        streamable_http_path: str | None = None,
        stateless_http: bool = True,
        json_response: bool = False,
        host: str = "127.0.0.1",
        transport_security: TransportSecuritySettings | None = None,
        health: Mapping[str, Any] | None = None,
    ) -> ASGIApp:
        """Build a Streamable HTTP ASGI app with OAuth 2.1 middleware and 503 error handlers.

        Args:
            server: ``MCPServer`` initialized with ``**auth.server_kwargs()``.
            streamable_http_path: Must match ``self.mcp_path`` if supplied; omit to use ``self.mcp_path``.
            stateless_http: Passed through to ``server.streamable_http_app`` (default ``True``).
            json_response: Return JSON instead of SSE for Streamable HTTP responses (default ``False``).
            host: Bind host used to build default ``TransportSecuritySettings`` (default ``"127.0.0.1"``).
            transport_security: Optional explicit ``TransportSecuritySettings`` overriding the default.
            health: Optional JSON payload served on ``GET``/``HEAD /health`` before ``Host`` validation.
                Omit (default ``None``) to leave ``/health`` unregistered.

        Returns:
            ASGI application ready for ``uvicorn`` or ``wrap_asgi``.

        Raises:
            ValueError: if ``streamable_http_path`` differs from ``self.mcp_path``.
        """
        resolved_path = normalize_mcp_path(streamable_http_path) if streamable_http_path is not None else self.mcp_path
        if resolved_path != self.mcp_path:
            raise ValueError(
                f"streamable_http_path={resolved_path!r} does not match MCPAuth(mcp_path={self.mcp_path!r}); "
                "configure mcp_path when constructing MCPAuth or MCPAuth.from_env() instead"
            )
        self.register_routes(server, mcp_path=resolved_path)

        effective_ts = (
            transport_security
            if transport_security is not None
            else build_transport_security(
                host=host,
                base_url=self.base_url,
                extra_origins=self.redirect_policy.allowed_origins,
            )
        )
        inner = server.streamable_http_app(
            streamable_http_path=resolved_path,
            stateless_http=stateless_http,
            json_response=json_response,
            transport_security=effective_ts,
            host=host,
        )
        inner.add_middleware(ServiceUnavailableMiddleware)
        inner.add_exception_handler(RefreshTokenStoreError, _handle_service_unavailable)
        inner.add_exception_handler(PolicyUnavailableError, _handle_service_unavailable)
        inner.add_exception_handler(TokenSizeError, _handle_token_size_error)
        app: ASGIApp = OAuthCompatMiddleware(inner, self._provider)
        if health is not None:
            app = HealthMiddleware(app, health)
        return app

    @classmethod
    def from_env(
        cls,
        prefix: str = "MCP_",
        *,
        base_url: str | None = None,
        env: Mapping[str, str] | None = None,
        server_name: str | None = None,
        scopes: Sequence[str] | None = None,
        required_scopes: Sequence[str] | None = None,
        default_firestore_collection: str = DEFAULT_FIRESTORE_COLLECTION,
        identity_provider: IdentityProvider | None = None,
        google_enforce_hd_for_domains: Sequence[str] | None = None,
        policy: AccessPolicy | None = None,
        refresh_store: RefreshTokenStore | None = None,
        static_clients: Sequence[StaticClient] = (),
        redirect_presets: RedirectPreset = DEFAULT_REDIRECT_PRESETS,
        redirect_uri_predicate: Callable[[str], bool] | None = None,
        on_event: EventCallback | None = None,
        sync_runner: SyncRunner | None = None,
        allow_ephemeral_refresh_store: bool = False,
        allow_unconsented_dynamic_clients: bool = False,
        allow_stateless_public_refresh: bool = False,
        cookie_prefix: str = "mcp_auth",
        mcp_path: str = MCP_PATH,
        cimd_resolver: HostResolver | None = None,
        cimd_transport: httpx.AsyncBaseTransport | None = None,
        cimd_clock: Callable[[], float] | None = None,
        clock: Callable[[], float] | None = None,
        error_page_support_text: str | None = None,
    ) -> MCPAuth:
        """Build and validate ``MCPAuth`` from environment variables with ``prefix`` (default ``"MCP_"``).

        Args:
            prefix: Environment variable prefix (default ``"MCP_"``).
            base_url: Optional explicit public origin overriding ``<prefix>BASE_URL``.
            env: Optional mapping read instead of ``os.environ``.
            server_name: Optional display name overriding ``<prefix>SERVER_NAME``.
            scopes: Optional MCP scopes overriding ``<prefix>SCOPES``.
            required_scopes: Optional required scopes (defaults to ``scopes``).
            default_firestore_collection: Default Firestore collection when ``<prefix>FIRESTORE_COLLECTION`` is unset.
            identity_provider: Optional pre-built ``IdentityProvider`` bypassing env provider lookup.
            google_enforce_hd_for_domains: Optional Google Workspace domains requiring a matching ``hd``
                claim on ``GoogleIdentityProvider``, overriding ``<prefix>GOOGLE_ENFORCE_HD_DOMAINS``.
            policy: Optional pre-built ``AccessPolicy`` bypassing ``<prefix>ALLOWED_EMAILS``.
            refresh_store: Optional pre-built ``RefreshTokenStore`` bypassing ``<prefix>REFRESH_STORE``.
            static_clients: Optional operator-configured static OAuth clients.
            redirect_presets: Built-in redirect presets (defaults to ``DEFAULT_REDIRECT_PRESETS``).
            redirect_uri_predicate: Optional custom redirect URI matcher.
            on_event: Optional structured audit event callback.
            sync_runner: Optional executor for synchronous policy/event callables.
            allow_ephemeral_refresh_store: Allow ``InMemoryRefreshTokenStore`` on Cloud Run.
            allow_unconsented_dynamic_clients: Allow ``consent_screen="never"`` with CIMD/DCR.
            allow_stateless_public_refresh: Allow ``StatelessRefreshTokenStore`` with public clients.
            cookie_prefix: Browser-binding cookie prefix (default ``"mcp_auth"``).
            mcp_path: Streamable HTTP endpoint path (default ``"/mcp"``).
            cimd_resolver: Optional injectable DNS resolver for CIMD tests.
            cimd_transport: Optional injectable ``httpx.AsyncBaseTransport`` for CIMD tests.
            cimd_clock: Optional injectable monotonic clock for CIMD tests.
            clock: Optional injectable epoch clock for deterministic tests.
            error_page_support_text: Optional extra support text shown on HTML error pages.

        Returns:
            Configured ``MCPAuth`` instance.

        Raises:
            ValueError: if required variables are missing, mutually exclusive variables are both set,
                or any setting fails validation.
        """
        return build_mcp_auth_from_env(
            cls,
            prefix,
            base_url=base_url,
            env=env,
            server_name=server_name,
            scopes=scopes,
            required_scopes=required_scopes,
            default_firestore_collection=default_firestore_collection,
            identity_provider=identity_provider,
            google_enforce_hd_for_domains=google_enforce_hd_for_domains,
            policy=policy,
            refresh_store=refresh_store,
            static_clients=static_clients,
            redirect_presets=redirect_presets,
            redirect_uri_predicate=redirect_uri_predicate,
            on_event=on_event,
            sync_runner=sync_runner,
            allow_ephemeral_refresh_store=allow_ephemeral_refresh_store,
            allow_unconsented_dynamic_clients=allow_unconsented_dynamic_clients,
            allow_stateless_public_refresh=allow_stateless_public_refresh,
            cookie_prefix=cookie_prefix,
            mcp_path=mcp_path,
            cimd_resolver=cimd_resolver,
            cimd_transport=cimd_transport,
            cimd_clock=cimd_clock,
            clock=clock,
            error_page_support_text=error_page_support_text,
        )

    def _remaining_session_seconds(self, auth_time: int, *, now: int | None = None) -> int:
        current = int(self._clock()) if now is None else now
        return (auth_time + self.max_session_ttl_seconds) - current

    @staticmethod
    def _extract_auth_time(claims: Mapping[str, Any]) -> int:
        raw = claims.get("auth_time")
        if isinstance(raw, int) and not isinstance(raw, bool):
            return raw
        return int(claims["iat"])

    async def _evaluate_policy(self, stage: str, identity: Identity) -> PolicyDecision:
        token = _CURRENT_SYNC_RUNNER.set(self.sync_runner)
        try:
            if stage == "sign_in":
                result = await self.policy.check_sign_in(identity)
            elif stage == "refresh":
                result = await self.policy.check_refresh(identity)
            else:
                result = await self.policy.check_access(identity)
            return normalize_policy_result(result)
        finally:
            _CURRENT_SYNC_RUNNER.reset(token)

    def _compute_effective_scopes(self, requested_scopes: list[str], decision: PolicyDecision) -> list[str]:
        base_requested = list(requested_scopes)
        if decision.scopes is not None:
            allowed = set(decision.scopes)
            return [s for s in base_requested if s in allowed]
        if self.scopes:
            server_set = set(self.scopes)
            return [s for s in base_requested if s in server_set]
        return base_requested

    async def _emit_event(
        self,
        event_type: AuthEventType,
        *,
        provider: str | None = None,
        client_id: str | None = None,
        email_hash: str | None = None,
        subject: str | None = None,
        reason: str | None = None,
        redirect_host: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        if self.on_event is None:
            return
        event = AuthEvent(
            type=event_type,
            timestamp=self._clock(),
            provider=provider,
            client_id=client_id,
            email_hash=email_hash,
            subject=subject,
            reason=reason,
            redirect_host=redirect_host,
            metadata=metadata or {},
        )
        try:
            if inspect.iscoroutinefunction(self.on_event):
                await self.on_event(event)
            else:
                callback = self.on_event
                token = _CURRENT_SYNC_RUNNER.set(self.sync_runner)
                try:
                    result = await _run_sync(lambda: callback(event))
                finally:
                    _CURRENT_SYNC_RUNNER.reset(token)
                if inspect.isawaitable(result):
                    await result
        except Exception:
            logger.warning("on_event callback raised an exception for event=%s", event_type)

    async def handle_start(self, request: StarletteRequest) -> Response:
        """Bind the browser cookie and redirect straight to the upstream IdP when consent is skipped."""
        return await _handle_start(self, request)

    async def handle_consent(self, request: StarletteRequest) -> Response:
        """Render or process the per-client consent page."""
        return await _handle_consent(self, request)

    async def handle_consent_get(self, request: StarletteRequest) -> Response:
        """Render the zero-JS per-client consent page and set the SameSite=Lax HttpOnly CSRF cookie."""
        return await _handle_consent_get(self, request)

    async def handle_consent_post(self, request: StarletteRequest) -> Response:
        """Verify CSRF cookie and signed consent state, then redirect upstream or return ``access_denied``."""
        return await _handle_consent_post(self, request)

    async def handle_callback(self, request: StarletteRequest) -> Response:
        """Complete upstream sign-in, evaluate ``AccessPolicy``, and redirect an encrypted authorization code."""
        return await _handle_callback(self, request)
