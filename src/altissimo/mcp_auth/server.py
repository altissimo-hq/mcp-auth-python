"""Core ``MCPAuth`` facade and OAuth 2.1 authorization server implementation."""

from __future__ import annotations

import html
import inspect
import logging
import os
import re
import secrets
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlencode, urlparse
from weakref import WeakSet

import anyio
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull, OAuthToken, ProtectedResourceMetadata
from pydantic import AnyUrl, TypeAdapter
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from altissimo.mcp_auth.cimd import (
    CIMDClientInformation,
    CIMDMetadataFetcher,
    HostResolver,
    StaticClientInformation,
    validate_cimd_allowed_host,
)
from altissimo.mcp_auth.context import MCPAccessToken
from altissimo.mcp_auth.crypto import KeyRing
from altissimo.mcp_auth.google import GoogleAccessDeniedError, GoogleIdentityProvider
from altissimo.mcp_auth.http import (
    MCP_PATH,
    REQUEST_USER_AGENT,
    HealthMiddleware,
    OAuthCompatMiddleware,
    ServiceUnavailableMiddleware,
    build_public_paths,
    build_transport_security,
    is_loopback_host,
    matches_public_paths,
    wrap_asgi,
)
from altissimo.mcp_auth.identity import IdentityProvider, generate_pkce_pair, validate_provider_name
from altissimo.mcp_auth.oidc import OIDCIdentityProvider
from altissimo.mcp_auth.policies import (
    _CURRENT_SYNC_RUNNER,
    AccessPolicy,
    AllOf,
    AllowEmails,
    AnyOf,
    _run_sync,
    normalize_policy_result,
)
from altissimo.mcp_auth.presets import (
    DEFAULT_REDIRECT_PRESETS,
    RedirectPolicy,
    RedirectPreset,
    is_loopback_http_uri,
)
from altissimo.mcp_auth.stores import (
    DEFAULT_FIRESTORE_COLLECTION,
    DEFAULT_FIRESTORE_DATABASE,
    REFRESH_REUSE_GRACE_SECONDS,
    FirestoreRefreshTokenStore,
    InMemoryRefreshTokenStore,
    RefreshTokenStore,
    StatelessRefreshTokenStore,
)
from altissimo.mcp_auth.types import (
    AuthEvent,
    AuthEventType,
    ConsentMode,
    EventCallback,
    FamilyAlreadyExistsError,
    Identity,
    IdentityVerificationError,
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
    from mcp.server.mcpserver import MCPServer
    from mcp.server.transport_security import TransportSecuritySettings
    from starlette.requests import Request as StarletteRequest
    from starlette.types import ASGIApp

logger = logging.getLogger("altissimo.mcp_auth")

CONSENT_PATH = "/oauth/consent"
START_PATH = "/oauth/start"
ROOT_PRM_PATH = "/.well-known/oauth-protected-resource"

STATE_TTL_SECONDS = 600
AUTH_CODE_TTL_SECONDS = 300
DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 3600
MIN_ACCESS_TOKEN_TTL_SECONDS = 60
MAX_ACCESS_TOKEN_TTL_SECONDS = 86400
DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600
MIN_REFRESH_TOKEN_TTL_SECONDS = 300
MAX_REFRESH_TOKEN_TTL_SECONDS = 90 * 24 * 3600
MIN_REFRESH_GRACE_SECONDS = 0
MAX_REFRESH_GRACE_SECONDS = 300
DEFAULT_MAX_SESSION_DAYS = 90

_MAX_CONSENT_FORM_BYTES = 65536
_MAX_CLIENT_NAME_LEN = 120
_MAX_DCR_REDIRECT_URIS = 10
_MAX_DCR_URI_LEN = 512
_MAX_DCR_SCOPE_LEN = 512
_MAX_CLIENT_ID_JWT_BYTES = 4096
_MAX_ACCESS_TOKEN_BYTES = 4096

_COOKIE_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_ANY_URL_ADAPTER: TypeAdapter[AnyUrl] = TypeAdapter(AnyUrl)


def normalize_base_url(raw: str, *, name: str = "base_url") -> str:
    """Validate and normalize an origin-only ``base_url`` (no non-empty path, query, fragment, or credentials)."""
    cleaned = raw.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Invalid {name} {raw!r}: expected an https:// origin (or http:// loopback)")
    scheme = parsed.scheme.lower()
    if scheme != "https" and not is_loopback_host(parsed.hostname):
        raise ValueError(f"{name} must use https:// (got {raw!r}); http:// is only allowed on loopback")
    if parsed.query or parsed.fragment or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{name} must not contain query parameters, fragments, or credentials: {raw!r}")
    if parsed.path not in ("", "/"):
        raise ValueError(
            f"{name} must be an origin only without a path prefix (got {raw!r}); "
            "mount MCP and OAuth routes at root paths on the origin"
        )
    try:
        port = parsed.port
    except ValueError as err:
        raise ValueError(f"Invalid port in {name}: {raw!r}") from err

    host = parsed.hostname.lower()
    host_fmt = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{scheme}://{host_fmt}:{port}"
    return f"{scheme}://{host_fmt}"


def normalize_resource_url(raw: str) -> str:
    """Normalize an RFC 8707 resource URL (lowercase scheme/host, strip default ports and trailing slash)."""
    cleaned = raw.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Invalid resource URL: {raw!r}")
    if parsed.query or parsed.fragment or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Invalid resource URL: {raw!r}")
    try:
        port = parsed.port
    except ValueError as err:
        raise ValueError(f"Invalid port in resource URL: {raw!r}") from err

    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    host_fmt = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    origin = (
        f"{scheme}://{host_fmt}:{port}" if (port is not None and port != default_port) else f"{scheme}://{host_fmt}"
    )
    path = parsed.path.rstrip("/")
    return f"{origin}{path}"


def _normalize_mcp_path(mcp_path: str) -> str:
    cleaned = mcp_path.strip()
    if not cleaned.startswith("/") or "?" in cleaned or "#" in cleaned:
        raise ValueError(f"Invalid mcp_path {mcp_path!r}: must start with '/' and have no query/fragment")
    stripped = cleaned.rstrip("/")
    return stripped or "/"


def _parse_csv(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def _parse_scopes_env(raw: str | None) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return ()
    parts = [p.strip() for chunk in raw.split(",") for p in chunk.split() if p.strip()]
    return tuple(dict.fromkeys(parts))


def _parse_bool_env(raw: str | None, *, default: bool, name: str) -> bool:
    if raw is None or not raw.strip():
        return default
    cleaned = raw.strip().lower()
    if cleaned in ("true", "1", "yes", "on"):
        return True
    if cleaned in ("false", "0", "no", "off"):
        return False
    raise ValueError(f"{name} must be a boolean ('true' or 'false'), got {raw!r}")


def _parse_int_env(raw: str | None, *, default: int, min_val: int, max_val: int | None, name: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as err:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from err
    if value < min_val or (max_val is not None and value > max_val):
        bound = f">= {min_val}" if max_val is None else f"between {min_val} and {max_val}"
        raise ValueError(f"{name} must be {bound}, got {value}")
    return value


def _validate_int_bound(value: int, *, min_val: int, max_val: int | None, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < min_val or (max_val is not None and value > max_val):
        bound = f">= {min_val}" if max_val is None else f"between {min_val} and {max_val}"
        raise ValueError(f"{name} must be {bound}, got {value}")
    return value


def _policy_logs_unpinned_subject(policy: AccessPolicy) -> bool:
    if isinstance(policy, AllowEmails):
        return policy.should_log_unpinned_subject
    if isinstance(policy, (AllOf, AnyOf)):
        return any(_policy_logs_unpinned_subject(child) for child in policy.policies)
    return False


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


class _OAuthServerProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """Internal MCP ``OAuthAuthorizationServerProvider`` implementation driven by ``MCPAuth``."""

    def __init__(self, auth: MCPAuth) -> None:
        self._auth = auth

    @property
    def issuer(self) -> str:
        return self._auth.base_url

    @property
    def cimd_enabled(self) -> bool:
        return self._auth.cimd_enabled

    @property
    def server_name(self) -> str:
        return self._auth.server_name

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = list(client_info.redirect_uris or [])
        user_agent = REQUEST_USER_AGENT.get() or "<unknown>"
        if not uris:
            logger.warning("Rejected /register: missing redirect_uris (user_agent=%r)", user_agent)
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="At least one redirect_uri is required",
            )
        if len(uris) > _MAX_DCR_REDIRECT_URIS:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description=f"At most {_MAX_DCR_REDIRECT_URIS} redirect_uris are permitted",
            )

        if client_info.client_name is not None and len(client_info.client_name) > _MAX_CLIENT_NAME_LEN:
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description=f"client_name must be at most {_MAX_CLIENT_NAME_LEN} characters",
            )
        if client_info.scope is not None and len(client_info.scope) > _MAX_DCR_SCOPE_LEN:
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description=f"scope must be at most {_MAX_DCR_SCOPE_LEN} characters",
            )

        for uri in uris:
            if len(str(uri)) > _MAX_DCR_URI_LEN:
                raise RegistrationError(
                    error="invalid_redirect_uri",
                    error_description=f"Each redirect_uri must be at most {_MAX_DCR_URI_LEN} characters",
                )

        allowed_uris = [uri for uri in uris if self._auth.redirect_policy.is_allowed(str(uri))]
        rejected_uris = [str(uri) for uri in uris if not self._auth.redirect_policy.is_allowed(str(uri))]

        if not allowed_uris:
            logger.warning(
                "Rejected /register: no allowed redirect_uris (rejected=%s, user_agent=%r)",
                rejected_uris,
                user_agent,
            )
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="None of the requested redirect_uris are permitted by this server",
            )

        if rejected_uris:
            logger.info(
                "Filtered /register redirect_uris: kept=%d dropped=%s user_agent=%r",
                len(allowed_uris),
                rejected_uris,
                user_agent,
            )
            client_info.redirect_uris = allowed_uris

        payload: dict[str, Any] = {
            "redirect_uris": [str(u) for u in allowed_uris],
            "token_endpoint_auth_method": client_info.token_endpoint_auth_method,
            "grant_types": list(client_info.grant_types),
            "response_types": list(client_info.response_types),
        }
        if client_info.scope is not None:
            payload["scope"] = client_info.scope
        if client_info.client_name is not None:
            payload["client_name"] = client_info.client_name

        try:
            client_jwt = self._auth.keyring.encode_jwt(
                payload,
                purpose="client",
                issuer=self._auth.base_url,
                ttl_seconds=None,
                max_bytes=_MAX_CLIENT_ID_JWT_BYTES,
            )
        except TokenSizeError as err:
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description="Encoded client registration exceeds maximum size",
            ) from err

        client_info.client_id = client_jwt
        if client_info.token_endpoint_auth_method != "none":
            client_info.client_secret = self._auth.keyring.derive_client_secret(
                client_jwt,
                key_entry=self._auth.keyring.primary,
            )
            client_info.client_secret_expires_at = 0
        else:
            client_info.client_secret = None
            client_info.client_secret_expires_at = None

        await self._auth._emit_event(
            "client_registered",
            client_id=client_jwt,
            redirect_host=urlparse(str(allowed_uris[0])).netloc,
            metadata={"auth_method": client_info.token_endpoint_auth_method, "redirect_count": len(allowed_uris)},
        )

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        default_scope = " ".join(self._auth.scopes) if self._auth.scopes else None

        # Static clients ALWAYS take priority, even if their ID starts with https://.
        static_client = self._auth._static_clients_by_id.get(client_id)
        if static_client is not None:
            return StaticClientInformation.model_validate(
                {
                    "client_id": static_client.client_id,
                    "client_secret": static_client.client_secret,
                    "client_secret_expires_at": 0 if static_client.client_secret is not None else None,
                    "redirect_uris": list(static_client.redirect_uris),
                    "token_endpoint_auth_method": static_client.token_endpoint_auth_method,
                    "grant_types": list(static_client.grant_types),
                    "response_types": list(static_client.response_types),
                    "scope": static_client.scope if static_client.scope is not None else default_scope,
                    "client_name": static_client.client_name or None,
                }
            )

        if client_id.startswith("https://"):
            if not self._auth.cimd_enabled:
                return None
            doc = await self._auth._cimd_fetcher.fetch(client_id)
            if doc is None:
                return None

            allowed_uris = [uri for uri in doc.redirect_uris if self._auth.redirect_policy.is_allowed(uri)]
            dropped_count = len(doc.redirect_uris) - len(allowed_uris)
            if dropped_count:
                logger.info(
                    "Filtered CIMD redirect_uris for host=%s: kept=%d dropped=%d",
                    doc.host,
                    len(allowed_uris),
                    dropped_count,
                )
            if not allowed_uris:
                logger.warning("Rejected CIMD client for host=%s reason=no_allowed_redirect_uris", doc.host)
                return None

            cimd_client = CIMDClientInformation.model_validate(
                {
                    "client_id": doc.client_id,
                    "client_secret": None,
                    "client_secret_expires_at": None,
                    "redirect_uris": allowed_uris,
                    "token_endpoint_auth_method": "none",
                    "grant_types": list(doc.grant_types),
                    "response_types": list(doc.response_types),
                    "scope": default_scope,
                    "client_name": doc.client_name,
                }
            )
            cimd_client._cimd_host = doc.host
            cimd_client._redirect_allowed_checker = self._auth.redirect_policy.is_allowed
            return cimd_client

        if not self._auth.dcr_enabled:
            return None

        decoded = self._auth.keyring.decode_jwt(
            client_id,
            purpose="client",
            issuer=self._auth.base_url,
            require_exp=False,
        )
        if decoded is None:
            return None
        claims, verifying_key = decoded

        raw_uris = claims.get("redirect_uris")
        if not isinstance(raw_uris, list) or not raw_uris:
            return None
        if not all(isinstance(u, str) and self._auth.redirect_policy.is_allowed(u) for u in raw_uris):
            return None

        auth_method = claims.get("token_endpoint_auth_method") or "client_secret_post"
        # Bind client_secret derivation to the specific signing key that minted client_id.
        secret = (
            self._auth.keyring.derive_client_secret(client_id, key_entry=verifying_key)
            if auth_method != "none"
            else None
        )
        secret_expires = 0 if secret is not None else None
        return OAuthClientInformationFull.model_validate(
            {
                "client_id": client_id,
                "client_id_issued_at": int(claims["iat"]),
                "client_secret": secret,
                "client_secret_expires_at": secret_expires,
                "redirect_uris": raw_uris,
                "token_endpoint_auth_method": auth_method,
                "grant_types": claims.get("grant_types", ["authorization_code", "refresh_token"]),
                "response_types": claims.get("response_types", ["code"]),
                "scope": claims.get("scope") if claims.get("scope") is not None else default_scope,
                "client_name": claims.get("client_name"),
            }
        )

    def _validate_resource(self, resource: str | None) -> str:
        # When resource is omitted, bind to canonical resource_server_url (never None).
        if resource is None:
            return self._auth.resource_server_url
        try:
            normalized_req = normalize_resource_url(resource)
        except ValueError as err:
            raise AuthorizeError(
                error="invalid_target",
                error_description="Requested resource is not a valid URL",
            ) from err
        if normalized_req != normalize_resource_url(self._auth.resource_server_url):
            raise AuthorizeError(
                error="invalid_target",
                error_description="Requested resource does not match this MCP server",
            )
        return self._auth.resource_server_url

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        redirect_str = str(params.redirect_uri)
        is_static = isinstance(client, StaticClientInformation)
        if not is_static and not self._auth.redirect_policy.is_allowed(redirect_str):
            raise AuthorizeError(
                error="invalid_request",
                error_description="Redirect URI is not permitted by this server",
            )
        try:
            client.validate_redirect_uri(params.redirect_uri)
        except InvalidRedirectUriError as err:
            raise AuthorizeError(error="invalid_request", error_description=str(err)) from None

        resource = self._validate_resource(params.resource)

        # Default omitted scope on /authorize to server's configured scopes.
        requested_scopes = list(params.scopes) if params.scopes else list(self._auth.scopes)

        if isinstance(client, CIMDClientInformation):
            client_type = "cimd"
        elif is_static:
            client_type = "static"
        else:
            client_type = "dcr"

        consent_payload: dict[str, Any] = {
            "client_id": client.client_id,
            "client_type": client_type,
            "client_name": client.client_name,
            "redirect_uri": redirect_str,
            "redirect_uri_provided_explicitly": params.redirect_uri_provided_explicitly,
            "code_challenge": params.code_challenge,
            "client_state": params.state,
            "scopes": requested_scopes,
            "resource": resource,
        }
        if isinstance(client, CIMDClientInformation) and client.cimd_host:
            consent_payload["cimd_host"] = client.cimd_host

        consent_jwt = self._auth.keyring.encode_jwt(
            consent_payload,
            purpose="consent",
            issuer=self._auth.base_url,
            ttl_seconds=STATE_TTL_SECONDS,
        )

        skip_consent = self._auth.consent_screen == "never" or (
            self._auth.consent_screen == "auto" and client_type == "static"
        )
        if skip_consent:
            return f"{self._auth.base_url}{START_PATH}?{urlencode({'state': consent_jwt})}"
        return f"{self._auth.base_url}{CONSENT_PATH}?{urlencode({'state': consent_jwt})}"

    async def load_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: str,
    ) -> AuthorizationCode | None:
        decoded = self._auth.keyring.decode_jwt(
            authorization_code,
            purpose="code",
            issuer=self._auth.base_url,
            require_exp=True,
        )
        if decoded is None:
            return None
        claims, _ = decoded
        if claims.get("client_id") != client.client_id:
            return None
        return AuthorizationCode(
            code=authorization_code,
            scopes=list(claims.get("scopes") or []),
            expires_at=float(claims["exp"]),
            client_id=client.client_id,
            code_challenge=str(claims["code_challenge"]),
            redirect_uri=_ANY_URL_ADAPTER.validate_python(claims["redirect_uri"]),
            redirect_uri_provided_explicitly=bool(claims.get("redirect_uri_provided_explicitly", True)),
            resource=claims.get("resource") or self._auth.resource_server_url,
            subject=claims.get("sub"),
        )

    @staticmethod
    def _is_public_client(client: OAuthClientInformationFull) -> bool:
        return client.token_endpoint_auth_method == "none"

    def _mint_tokens(
        self,
        *,
        client_id: str,
        identity: Identity,
        scopes: list[str],
        resource: str | None,
        extra_claims: Mapping[str, Any] | None,
        auth_time: int | None = None,
        family_id: str | None = None,
        refresh_jti: str | None = None,
        now: int | None = None,
    ) -> OAuthToken:
        issued_at = int(self._auth._clock()) if now is None else now
        effective_auth_time = issued_at if auth_time is None else auth_time
        remaining = self._auth._remaining_session_seconds(effective_auth_time, now=issued_at)
        if remaining <= 0:
            raise TokenError(error="invalid_grant", error_description="Session lifetime expired; sign in again")

        access_ttl = min(self._auth.access_token_ttl, remaining)
        refresh_ttl = min(self._auth.refresh_token_ttl, remaining)
        target_resource = resource or self._auth.resource_server_url

        core_identity_claims: dict[str, Any] = {
            "client_id": client_id,
            "provider": identity.provider,
            "sub": identity.subject,
            "email": identity.email,
            "email_verified": identity.email_verified,
            "name": identity.name,
            "domain": identity.domain,
            "auth_time": effective_auth_time,
            "scopes": scopes,
            "resource": target_resource,
        }

        access_claims = dict(core_identity_claims)
        if extra_claims:
            access_claims["extra_claims"] = dict(extra_claims)

        try:
            access_jwt = self._auth.keyring.encode_jwt(
                access_claims,
                purpose="access",
                issuer=self._auth.base_url,
                ttl_seconds=access_ttl,
                audience=target_resource,
                now=issued_at,
                max_bytes=_MAX_ACCESS_TOKEN_BYTES,
            )
        except TokenSizeError:
            logger.warning(
                "Refused oversized access token (>%d bytes) for email_hash=%s",
                _MAX_ACCESS_TOKEN_BYTES,
                self._auth.email_log_id(identity.email),
            )
            raise

        # Refresh tokens carry core identity only; policy extra_claims are recomputed fresh on every refresh.
        refresh_claims = {**core_identity_claims, "fam": family_id} if family_id is not None else core_identity_claims
        refresh_jwt = self._auth.keyring.encode_jwt(
            refresh_claims,
            purpose="refresh",
            issuer=self._auth.base_url,
            ttl_seconds=refresh_ttl,
            jti=refresh_jti,
            now=issued_at,
        )
        return OAuthToken(
            access_token=access_jwt,
            token_type="Bearer",
            expires_in=access_ttl,
            scope=" ".join(scopes) if scopes else None,
            refresh_token=refresh_jwt,
        )

    @staticmethod
    def _identity_from_claims(claims: Mapping[str, Any], *, include_extra: bool = False) -> Identity | None:
        provider = claims.get("provider")
        sub = claims.get("sub")
        if not isinstance(provider, str) or not provider.strip() or not isinstance(sub, str) or not sub.strip():
            return None
        email = claims.get("email")
        if email is not None and not isinstance(email, str):
            return None
        email_verified = claims.get("email_verified") is True
        name = claims.get("name") if isinstance(claims.get("name"), str) else None
        domain = claims.get("domain") if isinstance(claims.get("domain"), str) else None
        raw_extra = claims.get("extra_claims")
        extra: Mapping[str, Any] = raw_extra if (include_extra and isinstance(raw_extra, dict)) else {}
        return Identity(
            provider=provider,
            subject=sub,
            email=email,
            email_verified=email_verified,
            name=name,
            domain=domain,
            claims=extra,
        )

    async def exchange_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: AuthorizationCode,
    ) -> OAuthToken:
        decoded = self._auth.keyring.decode_jwt(
            authorization_code.code,
            purpose="code",
            issuer=self._auth.base_url,
            require_exp=True,
        )
        if decoded is None:
            raise TokenError(error="invalid_grant", error_description="Invalid or expired authorization code")
        claims, _ = decoded
        if claims.get("client_id") != client.client_id:
            raise TokenError(error="invalid_grant", error_description="Invalid or expired authorization code")

        identity = self._identity_from_claims(claims, include_extra=True)
        if identity is None:
            raise TokenError(error="invalid_grant", error_description="Malformed authorization code identity")

        auth_time = self._auth._extract_auth_time(claims)
        now = int(self._auth._clock())
        remaining = self._auth._remaining_session_seconds(auth_time, now=now)
        if remaining <= 0:
            raise TokenError(error="invalid_grant", error_description="Session lifetime expired; sign in again")

        scopes = list(authorization_code.scopes)
        if any(req not in scopes for req in self._auth.required_scopes):
            raise TokenError(error="invalid_scope", error_description="Required scopes were not granted")

        family_id: str | None = None
        refresh_jti: str | None = None
        if not self._auth.is_stateless_refresh:
            code_jti = claims.get("jti")
            if not isinstance(code_jti, str) or not code_jti:
                raise TokenError(error="invalid_grant", error_description="Invalid or expired authorization code")
            family_id = code_jti
            refresh_jti = secrets.token_urlsafe(24)

        extra_claims = claims.get("extra_claims") if isinstance(claims.get("extra_claims"), dict) else None
        # Mint tokens before persisting the family so TokenSizeError never leaves an orphan record.
        issued_tokens = self._mint_tokens(
            client_id=client.client_id,
            identity=identity,
            scopes=scopes,
            resource=authorization_code.resource or self._auth.resource_server_url,
            extra_claims=extra_claims,
            auth_time=auth_time,
            family_id=family_id,
            refresh_jti=refresh_jti,
            now=now,
        )

        if family_id is not None and refresh_jti is not None:
            refresh_exp = now + min(self._auth.refresh_token_ttl, remaining)
            try:
                await self._auth.refresh_store.create_family(
                    family_id=family_id,
                    client_id=client.client_id,
                    jti=refresh_jti,
                    expires_at=refresh_exp,
                )
            except FamilyAlreadyExistsError:
                await self._auth.refresh_store.revoke_family(family_id=family_id)
                logger.warning(
                    "Authorization code replay detected; revoked family=%s for email_hash=%s",
                    family_id[:8],
                    self._auth.email_log_id(identity.email),
                )
                raise TokenError(
                    error="invalid_grant",
                    error_description="Authorization code has already been used",
                ) from None

        return issued_tokens

    async def load_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: str,
    ) -> RefreshToken | None:
        decoded = self._auth.keyring.decode_jwt(
            refresh_token,
            purpose="refresh",
            issuer=self._auth.base_url,
            require_exp=True,
        )
        if decoded is None:
            return None
        claims, _ = decoded
        if claims.get("client_id") != client.client_id:
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=client.client_id,
            scopes=list(claims.get("scopes") or []),
            expires_at=int(claims["exp"]),
            resource=claims.get("resource") or self._auth.resource_server_url,
            subject=claims.get("sub"),
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        decoded = self._auth.keyring.decode_jwt(
            refresh_token.token,
            purpose="refresh",
            issuer=self._auth.base_url,
            require_exp=True,
        )
        if decoded is None:
            raise TokenError(error="invalid_grant", error_description="Invalid or expired refresh token")
        claims, _ = decoded
        if claims.get("client_id") != client.client_id:
            raise TokenError(error="invalid_grant", error_description="Invalid or expired refresh token")

        identity = self._identity_from_claims(claims, include_extra=False)
        if identity is None:
            raise TokenError(error="invalid_grant", error_description="Invalid refresh token identity")

        auth_time = self._auth._extract_auth_time(claims)
        now = int(self._auth._clock())
        remaining = self._auth._remaining_session_seconds(auth_time, now=now)
        if remaining <= 0:
            logger.warning(
                "Token refresh denied: max session lifetime exceeded for email_hash=%s",
                self._auth.email_log_id(identity.email),
            )
            await self._auth._emit_event(
                "session_cap_exceeded",
                provider=identity.provider,
                client_id=client.client_id,
                email_hash=self._auth.email_log_id(identity.email),
                subject=identity.subject,
            )
            raise TokenError(error="invalid_grant", error_description="Session lifetime expired; sign in again")

        # Evaluate AccessPolicy before rotating the token family so transient 503 outages do not burn the token.
        try:
            decision = await self._auth._evaluate_policy("refresh", identity)
        except PolicyUnavailableError:
            raise
        except Exception as err:
            logger.warning(
                "Policy refresh check failed with unexpected error for email_hash=%s",
                self._auth.email_log_id(identity.email),
            )
            raise PolicyUnavailableError("Authorization policy backend is temporarily unavailable") from err

        if not decision.allowed:
            raw_fam = claims.get("fam")
            if isinstance(raw_fam, str) and raw_fam and not self._auth.is_stateless_refresh:
                await self._auth.refresh_store.revoke_family(family_id=raw_fam)
            logger.warning("Token refresh denied for email_hash=%s", self._auth.email_log_id(identity.email))
            raise TokenError(
                error="invalid_grant",
                error_description=decision.reason or "Account is no longer authorized",
            )

        effective_scopes = self._auth._compute_effective_scopes(list(scopes), decision)
        if any(req not in effective_scopes for req in self._auth.required_scopes):
            raise TokenError(error="invalid_grant", error_description="Required scope is no longer granted")

        family_id: str | None = None
        next_jti: str | None = None
        if self._auth.is_stateless_refresh:
            if self._is_public_client(client):
                store = self._auth.refresh_store
                if isinstance(store, StatelessRefreshTokenStore) and not store.allow_stateless_public_refresh:
                    raise TokenError(
                        error="invalid_grant",
                        error_description="Public-client refresh requires a stateful RefreshTokenStore",
                    )
                next_jti = secrets.token_urlsafe(24)
        else:
            raw_family = claims.get("fam")
            presented_jti = claims.get("jti")
            if (
                not isinstance(raw_family, str)
                or not raw_family
                or not isinstance(presented_jti, str)
                or not presented_jti
            ):
                logger.warning(
                    "Token refresh denied: token missing rotation claims for email_hash=%s",
                    self._auth.email_log_id(identity.email),
                )
                raise TokenError(
                    error="invalid_grant",
                    error_description="Refresh token must be rotated; sign in again",
                )
            family_id = raw_family
            proposed_jti = secrets.token_urlsafe(24)
            next_refresh_exp = now + min(self._auth.refresh_token_ttl, remaining)
            rotate_result = await self._auth.refresh_store.rotate_family(
                family_id=family_id,
                client_id=client.client_id,
                presented_jti=presented_jti,
                new_jti=proposed_jti,
                expires_at=next_refresh_exp,
            )
            if rotate_result.outcome == "reused":
                logger.warning(
                    "Refresh token reuse detected; revoked family=%s for email_hash=%s",
                    family_id[:8],
                    self._auth.email_log_id(identity.email),
                )
                await self._auth._emit_event(
                    "refresh_reuse_detected",
                    provider=identity.provider,
                    client_id=client.client_id,
                    email_hash=self._auth.email_log_id(identity.email),
                    subject=identity.subject,
                    metadata={"family_prefix": family_id[:8]},
                )
                raise TokenError(
                    error="invalid_grant",
                    error_description="Refresh token has already been used; sign in again",
                )
            if rotate_result.outcome != "ok" or not rotate_result.active_jti:
                logger.warning(
                    "Token refresh denied: unknown or expired family=%s for email_hash=%s",
                    family_id[:8],
                    self._auth.email_log_id(identity.email),
                )
                raise TokenError(
                    error="invalid_grant",
                    error_description="Refresh token is no longer valid; sign in again",
                )
            next_jti = rotate_result.active_jti

        logger.info("Token refreshed for email_hash=%s", self._auth.email_log_id(identity.email))
        await self._auth._emit_event(
            "token_refreshed",
            provider=identity.provider,
            client_id=client.client_id,
            email_hash=self._auth.email_log_id(identity.email),
            subject=identity.subject,
        )
        return self._mint_tokens(
            client_id=client.client_id,
            identity=identity,
            scopes=effective_scopes,
            resource=refresh_token.resource or self._auth.resource_server_url,
            extra_claims=decision.extra_claims,
            auth_time=auth_time,
            family_id=family_id,
            refresh_jti=next_jti,
            now=now,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        decoded = self._auth.keyring.decode_jwt(
            token,
            purpose="access",
            issuer=self._auth.base_url,
            audience=self._auth.resource_server_url,
            require_exp=True,
        )
        if decoded is None:
            return None
        claims, _ = decoded
        client_id = claims.get("client_id")
        if not isinstance(client_id, str) or not client_id:
            return None

        identity = self._identity_from_claims(claims, include_extra=True)
        if identity is None:
            return None

        if "auth_time" in claims:
            raw_auth_time = claims["auth_time"]
            if (
                not isinstance(raw_auth_time, int)
                or isinstance(raw_auth_time, bool)
                or self._auth._remaining_session_seconds(raw_auth_time) <= 0
            ):
                return None

        try:
            decision = await self._auth._evaluate_policy("access", identity)
        except PolicyUnavailableError:
            logger.warning(
                "Access policy backend unavailable for email_hash=%s; returning 503",
                self._auth.email_log_id(identity.email),
            )
            raise
        except Exception:
            logger.warning(
                "Access policy check failed for email_hash=%s; failing closed",
                self._auth.email_log_id(identity.email),
            )
            return None
        if not decision.allowed:
            return None

        access_token = MCPAccessToken(
            token=token,
            client_id=client_id,
            scopes=list(claims.get("scopes") or []),
            expires_at=int(claims["exp"]),
            resource=claims.get("resource") or self._auth.resource_server_url,
            subject=identity.subject,
            claims={"iss": claims["iss"]},
        )
        access_token._identity = identity
        return access_token

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if isinstance(token, RefreshToken) and not self._auth.is_stateless_refresh:
            decoded = self._auth.keyring.decode_jwt(
                token.token,
                purpose="refresh",
                issuer=self._auth.base_url,
                require_exp=False,
            )
            if decoded is not None:
                claims, _ = decoded
                fam = claims.get("fam")
                if isinstance(fam, str) and fam:
                    await self._auth.refresh_store.revoke_family(family_id=fam)
        return None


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
        self.mcp_path = _normalize_mcp_path(mcp_path)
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

        self.access_token_ttl = _validate_int_bound(
            access_token_ttl,
            min_val=MIN_ACCESS_TOKEN_TTL_SECONDS,
            max_val=MAX_ACCESS_TOKEN_TTL_SECONDS,
            name="access_token_ttl",
        )
        self.refresh_token_ttl = _validate_int_bound(
            refresh_token_ttl,
            min_val=MIN_REFRESH_TOKEN_TTL_SECONDS,
            max_val=MAX_REFRESH_TOKEN_TTL_SECONDS,
            name="refresh_token_ttl",
        )
        validated_grace: int | None = None
        if refresh_grace_seconds is not None:
            validated_grace = _validate_int_bound(
                refresh_grace_seconds,
                min_val=MIN_REFRESH_GRACE_SECONDS,
                max_val=MAX_REFRESH_GRACE_SECONDS,
                name="refresh_grace_seconds",
            )
        self.max_session_days = _validate_int_bound(max_session_days, min_val=1, max_val=None, name="max_session_days")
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

        # Enforce explicit refresh_store on HTTPS and Cloud Run (K_SERVICE).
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
        return self.base_url if self.mcp_path == "/" else f"{self.base_url}{self.mcp_path}"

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
        path = _normalize_mcp_path(mcp_path) if mcp_path is not None else self.mcp_path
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
        resolved_path = _normalize_mcp_path(mcp_path) if mcp_path is not None else self.mcp_path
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
        resolved_path = _normalize_mcp_path(mcp_path) if mcp_path is not None else self.mcp_path
        resource_url = self.base_url if resolved_path == "/" else f"{self.base_url}{resolved_path}"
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
        resolved_path = _normalize_mcp_path(mcp_path) if mcp_path is not None else self.mcp_path
        server.custom_route(CONSENT_PATH, methods=["GET", "POST"])(self.handle_consent)
        server.custom_route(START_PATH, methods=["GET"])(self.handle_start)
        server.custom_route(self.callback_path, methods=["GET"])(self.handle_callback)

        if resolved_path != "/":
            resource_url = f"{self.base_url}{resolved_path}"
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
        resolved_path = _normalize_mcp_path(streamable_http_path) if streamable_http_path is not None else self.mcp_path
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
        source = os.environ if env is None else env

        def var(suffix: str) -> str:
            return f"{prefix}{suffix}"

        missing: list[str] = []

        raw_base = base_url if base_url is not None else source.get(var("BASE_URL"), "")
        if not raw_base or not raw_base.strip():
            missing.append(var("BASE_URL"))

        raw_key = source.get(var("SIGNING_KEY"), "").strip()
        raw_keys = source.get(var("SIGNING_KEYS"), "").strip()
        if raw_key and raw_keys:
            raise ValueError(f"Set either {var('SIGNING_KEY')} or {var('SIGNING_KEYS')}, not both simultaneously.")
        if not raw_key and not raw_keys:
            missing.append(var("SIGNING_KEY"))
            signing_keys: list[str] = []
        elif raw_keys:
            signing_keys = _parse_csv(raw_keys)
            if not signing_keys:
                missing.append(var("SIGNING_KEYS"))
        else:
            signing_keys = [raw_key]

        resolved_provider: IdentityProvider | None = identity_provider
        if resolved_provider is None:
            provider_kind = source.get(var("IDENTITY_PROVIDER"), "").strip().lower() or "google"
            if provider_kind == "google":
                raw_json = source.get(var("GOOGLE_CLIENT_SECRET_JSON"), "").strip()
                g_id = source.get(var("GOOGLE_CLIENT_ID"), "").strip()
                g_secret = source.get(var("GOOGLE_CLIENT_SECRET"), "").strip()
                if raw_json and (g_id or g_secret):
                    raise ValueError(
                        f"{var('GOOGLE_CLIENT_SECRET_JSON')} is mutually exclusive with "
                        f"{var('GOOGLE_CLIENT_ID')} / {var('GOOGLE_CLIENT_SECRET')}."
                    )
                if not raw_json:
                    if not g_id:
                        missing.append(var("GOOGLE_CLIENT_ID"))
                    if not g_secret:
                        missing.append(var("GOOGLE_CLIENT_SECRET"))
            elif provider_kind == "oidc":
                oidc_issuer = source.get(var("OIDC_ISSUER_URL"), "").strip()
                oidc_id = source.get(var("OIDC_CLIENT_ID"), "").strip()
                oidc_secret = source.get(var("OIDC_CLIENT_SECRET"), "").strip()
                if not oidc_issuer:
                    missing.append(var("OIDC_ISSUER_URL"))
                if not oidc_id:
                    missing.append(var("OIDC_CLIENT_ID"))
                if not oidc_secret:
                    missing.append(var("OIDC_CLIENT_SECRET"))
            else:
                raise ValueError(f"Invalid {var('IDENTITY_PROVIDER')} {provider_kind!r}: expected 'google' or 'oidc'.")

        resolved_policy: AccessPolicy | None = policy
        if resolved_policy is None:
            emails = _parse_csv(source.get(var("ALLOWED_EMAILS")))
            if not emails:
                missing.append(var("ALLOWED_EMAILS"))

        if missing:
            raise ValueError(
                "Missing required MCP auth configuration: " + ", ".join(missing) + ". Set these environment variables."
            )

        normalized_base = normalize_base_url(raw_base, name=var("BASE_URL"))

        if resolved_provider is None:
            provider_kind = source.get(var("IDENTITY_PROVIDER"), "").strip().lower() or "google"
            if provider_kind == "google":
                raw_json = source.get(var("GOOGLE_CLIENT_SECRET_JSON"), "").strip()
                if raw_json:
                    resolved_provider = GoogleIdentityProvider.from_client_secret_json(raw_json)
                else:
                    resolved_provider = GoogleIdentityProvider(
                        client_id=source.get(var("GOOGLE_CLIENT_ID"), "").strip(),
                        client_secret=source.get(var("GOOGLE_CLIENT_SECRET"), "").strip(),
                    )
            else:
                resolved_provider = OIDCIdentityProvider(
                    issuer_url=source.get(var("OIDC_ISSUER_URL"), "").strip(),
                    client_id=source.get(var("OIDC_CLIENT_ID"), "").strip(),
                    client_secret=source.get(var("OIDC_CLIENT_SECRET"), "").strip(),
                )

        if resolved_policy is None:
            emails = _parse_csv(source.get(var("ALLOWED_EMAILS")))
            subs = _parse_csv(source.get(var("ALLOWED_SUBS")))
            resolved_policy = AllowEmails(emails, allowed_subs=subs)

        resolved_server_name = (
            server_name if server_name is not None else (source.get(var("SERVER_NAME"), "").strip() or "MCP Server")
        )
        resolved_scopes = tuple(scopes) if scopes is not None else _parse_scopes_env(source.get(var("SCOPES")))

        raw_consent = source.get(var("CONSENT_SCREEN"), "").strip().lower() or "always"
        if raw_consent not in ("always", "auto", "never"):
            raise ValueError(f"Invalid {var('CONSENT_SCREEN')} {raw_consent!r}: expected 'always', 'auto', or 'never'.")
        consent_mode: ConsentMode = raw_consent  # type: ignore[assignment]

        access_ttl = _parse_int_env(
            source.get(var("ACCESS_TOKEN_TTL")),
            default=DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
            min_val=MIN_ACCESS_TOKEN_TTL_SECONDS,
            max_val=MAX_ACCESS_TOKEN_TTL_SECONDS,
            name=var("ACCESS_TOKEN_TTL"),
        )
        refresh_ttl = _parse_int_env(
            source.get(var("REFRESH_TOKEN_TTL")),
            default=DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
            min_val=MIN_REFRESH_TOKEN_TTL_SECONDS,
            max_val=MAX_REFRESH_TOKEN_TTL_SECONDS,
            name=var("REFRESH_TOKEN_TTL"),
        )
        grace_seconds = _parse_int_env(
            source.get(var("REFRESH_GRACE_SECONDS")),
            default=REFRESH_REUSE_GRACE_SECONDS,
            min_val=MIN_REFRESH_GRACE_SECONDS,
            max_val=MAX_REFRESH_GRACE_SECONDS,
            name=var("REFRESH_GRACE_SECONDS"),
        )
        max_days = _parse_int_env(
            source.get(var("MAX_SESSION_DAYS")),
            default=DEFAULT_MAX_SESSION_DAYS,
            min_val=1,
            max_val=None,
            name=var("MAX_SESSION_DAYS"),
        )

        cimd_enabled = _parse_bool_env(source.get(var("CIMD")), default=True, name=var("CIMD"))
        dcr_enabled = _parse_bool_env(source.get(var("DCR")), default=True, name=var("DCR"))
        cimd_allowed_hosts = _parse_csv(source.get(var("CIMD_ALLOWED_HOSTS")))
        allowed_redirect_uris = _parse_csv(source.get(var("ALLOWED_REDIRECT_URIS")))
        extra_redirect_prefixes = _parse_csv(source.get(var("EXTRA_REDIRECT_PREFIXES")))

        resolved_store: RefreshTokenStore | None = refresh_store
        if resolved_store is None:
            on_cloud_run = bool(source.get("K_SERVICE", "").strip())
            is_https = urlparse(normalized_base).scheme == "https"
            raw_store = source.get(var("REFRESH_STORE"), "").strip().lower()
            if not raw_store:
                if is_https or on_cloud_run:
                    raise ValueError(
                        f"{var('REFRESH_STORE')} must be set explicitly for HTTPS or Cloud Run deployments "
                        "(expected 'firestore' or 'stateless')."
                    )
                raw_store = "memory"

            if raw_store == "memory":
                if on_cloud_run and not allow_ephemeral_refresh_store:
                    raise ValueError(
                        f"{var('REFRESH_STORE')}=memory is not permitted when K_SERVICE is set without "
                        "allow_ephemeral_refresh_store=True; use 'firestore' or 'stateless'."
                    )
                resolved_store = InMemoryRefreshTokenStore(clock=clock, reuse_grace_seconds=grace_seconds)
            elif raw_store == "firestore":
                fs_project = (
                    source.get(var("FIRESTORE_PROJECT"), "").strip() or source.get("GOOGLE_CLOUD_PROJECT", "").strip()
                )
                if not fs_project:
                    raise ValueError(
                        f"{var('REFRESH_STORE')}=firestore requires {var('FIRESTORE_PROJECT')} "
                        "(or GOOGLE_CLOUD_PROJECT) to be set."
                    )
                fs_database = source.get(var("FIRESTORE_DATABASE"), "").strip() or DEFAULT_FIRESTORE_DATABASE
                fs_collection = source.get(var("FIRESTORE_COLLECTION"), "").strip() or default_firestore_collection
                resolved_store = FirestoreRefreshTokenStore(
                    project_id=fs_project,
                    database=fs_database,
                    collection=fs_collection,
                    clock=clock,
                    reuse_grace_seconds=grace_seconds,
                )
            elif raw_store == "stateless":
                resolved_store = StatelessRefreshTokenStore(
                    allow_stateless_public_refresh=allow_stateless_public_refresh
                )
            else:
                raise ValueError(
                    f"Invalid {var('REFRESH_STORE')} {raw_store!r}: expected 'memory', 'firestore', or 'stateless'."
                )

        return cls(
            base_url=normalized_base,
            signing_keys=signing_keys,
            identity_provider=resolved_provider,
            policy=resolved_policy,
            refresh_store=resolved_store,
            server_name=resolved_server_name,
            scopes=resolved_scopes,
            required_scopes=required_scopes,
            mcp_path=mcp_path,
            consent_screen=consent_mode,
            allow_unconsented_dynamic_clients=allow_unconsented_dynamic_clients,
            allow_ephemeral_refresh_store=allow_ephemeral_refresh_store,
            cookie_prefix=cookie_prefix,
            redirect_presets=redirect_presets,
            allowed_redirect_uris=allowed_redirect_uris,
            extra_redirect_prefixes=extra_redirect_prefixes,
            redirect_uri_predicate=redirect_uri_predicate,
            static_clients=static_clients,
            cimd_enabled=cimd_enabled,
            dcr_enabled=dcr_enabled,
            cimd_allowed_hosts=cimd_allowed_hosts,
            cimd_resolver=cimd_resolver,
            cimd_transport=cimd_transport,
            cimd_clock=cimd_clock,
            access_token_ttl=access_ttl,
            refresh_token_ttl=refresh_ttl,
            refresh_grace_seconds=grace_seconds,
            max_session_days=max_days,
            sync_runner=sync_runner,
            on_event=on_event,
            error_page_support_text=error_page_support_text,
            clock=clock,
        )

    # --- Internal helpers ---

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

    def _security_headers(self, *, style_nonce: str | None = None) -> dict[str, str]:
        if style_nonce is not None:
            csp = (
                "default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; "
                f"style-src 'nonce-{style_nonce}'; frame-ancestors 'none'"
            )
        else:
            csp = "default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        return {
            "Content-Security-Policy": csp,
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Cache-Control": "no-store",
        }

    def _render_error_page(self, *, title: str, message: str, status_code: int = 400) -> HTMLResponse:
        style_nonce = secrets.token_urlsafe(16)
        escaped_server = html.escape(self.server_name, quote=True)
        escaped_title = html.escape(title, quote=True)
        escaped_msg = html.escape(message, quote=True)
        support_html = ""
        if self.error_page_support_text:
            support_html = f'    <p class="note">{html.escape(self.error_page_support_text, quote=True)}</p>\n'
        body = (
            "<!DOCTYPE html>\n"
            '<html lang="en">\n'
            "<head>\n"
            '  <meta charset="utf-8">\n'
            '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"  <title>{escaped_title} — {escaped_server}</title>\n"
            f'  <style nonce="{style_nonce}">'
            "body{font-family:system-ui,-apple-system,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1.25rem;"
            "color:#1f2937;line-height:1.5}"
            ".card{border:1px solid #fca5a5;border-radius:10px;padding:1.5rem;background:#fff}"
            "h1{font-size:1.25rem;margin-top:0;color:#991b1b}"
            ".note{font-size:0.9rem;color:#4b5563}"
            "</style>\n"
            "</head>\n"
            "<body>\n"
            '  <main class="card">\n'
            f"    <h1>{escaped_title}</h1>\n"
            f"    <p>{escaped_msg}</p>\n"
            f"{support_html}"
            "  </main>\n"
            "</body>\n"
            "</html>\n"
        )
        return HTMLResponse(
            content=body,
            status_code=status_code,
            headers=self._security_headers(style_nonce=style_nonce),
        )

    def _clear_cookie(self, response: Response, name: str) -> None:
        response.delete_cookie(
            key=name,
            path="/",
            secure=self.is_https,
            httponly=True,
            samesite="lax",
        )

    def _is_state_redirect_allowed(self, *, redirect_uri: str, client_id: str) -> bool:
        static_client = self._static_clients_by_id.get(client_id)
        if static_client is not None:
            try:
                StaticClientInformation.model_validate(
                    {
                        "client_id": static_client.client_id,
                        "redirect_uris": list(static_client.redirect_uris),
                        "token_endpoint_auth_method": static_client.token_endpoint_auth_method,
                    }
                ).validate_redirect_uri(_ANY_URL_ADAPTER.validate_python(redirect_uri))
            except Exception:
                return False
            return True
        return self.redirect_policy.is_allowed(redirect_uri)

    def _validate_consent_state(self, raw_state: str | None) -> tuple[dict[str, Any] | None, Response | None]:
        if not raw_state:
            return None, self._render_error_page(
                title="Sign-in session missing",
                message=(
                    "The authorization request is missing its state parameter. "
                    "Please start sign-in again from your MCP client."
                ),
                status_code=400,
            )
        decoded = self.keyring.decode_jwt(
            raw_state,
            purpose="consent",
            issuer=self.base_url,
            require_exp=True,
        )
        if decoded is None:
            return None, self._render_error_page(
                title="Sign-in session expired",
                message=(
                    "This authorization request is invalid or has expired. "
                    "Please start sign-in again from your MCP client."
                ),
                status_code=400,
            )
        claims, _ = decoded
        redirect_uri = claims.get("redirect_uri")
        client_id = claims.get("client_id")
        code_challenge = claims.get("code_challenge")
        if (
            not isinstance(redirect_uri, str)
            or not isinstance(client_id, str)
            or not isinstance(code_challenge, str)
            or not self._is_state_redirect_allowed(redirect_uri=redirect_uri, client_id=client_id)
        ):
            return None, self._render_error_page(
                title="Disallowed redirect URI",
                message="The callback URL in this authorization request is not permitted by this server.",
                status_code=400,
            )
        return claims, None

    async def _begin_upstream_signin(
        self,
        claims: Mapping[str, Any],
        *,
        clear_consent_cookie: bool = False,
    ) -> RedirectResponse:
        redirect_uri = str(claims["redirect_uri"])
        signin_nonce = secrets.token_urlsafe(32)
        upstream_verifier, upstream_challenge = generate_pkce_pair()
        upstream_nonce = secrets.token_urlsafe(24)

        state_jwt = self.keyring.encode_jwt(
            {
                "browser_binding": self.keyring.hash_binding("browser_binding", signin_nonce),
                "upstream_pkce_verifier": upstream_verifier,
                "upstream_nonce": upstream_nonce,
                "client_id": claims["client_id"],
                "redirect_uri": redirect_uri,
                "redirect_uri_provided_explicitly": bool(claims.get("redirect_uri_provided_explicitly", True)),
                "code_challenge": claims["code_challenge"],
                "client_state": claims.get("client_state"),
                "scopes": list(claims.get("scopes") or []),
                "resource": claims.get("resource") or self.resource_server_url,
            },
            purpose="signin_state",
            issuer=self.base_url,
            ttl_seconds=STATE_TTL_SECONDS,
        )
        upstream_url_or_coro = self.identity_provider.build_authorize_url(
            state=state_jwt,
            redirect_uri=self.upstream_redirect_uri,
            code_challenge=upstream_challenge,
            nonce=upstream_nonce,
        )
        upstream_url = await upstream_url_or_coro if inspect.isawaitable(upstream_url_or_coro) else upstream_url_or_coro
        resp = RedirectResponse(url=upstream_url, status_code=302, headers=self._security_headers())
        if clear_consent_cookie:
            self._clear_cookie(resp, self.consent_cookie_name)
        resp.set_cookie(
            key=self.signin_cookie_name,
            value=signin_nonce,
            max_age=STATE_TTL_SECONDS,
            path="/",
            secure=self.is_https,
            httponly=True,
            samesite="lax",
        )
        return resp

    # --- Route handlers ---

    async def handle_start(self, request: StarletteRequest) -> Response:
        """Bind the browser cookie and redirect straight to the upstream IdP when consent is skipped."""
        raw_state = request.query_params.get("state")
        claims, error_response = self._validate_consent_state(raw_state)
        if error_response is not None or claims is None:
            return error_response or self._render_error_page(
                title="Invalid sign-in session",
                message="Please start sign-in again from your MCP client.",
                status_code=400,
            )
        client_type = str(claims.get("client_type") or "dcr")
        allowed_skip = self.consent_screen == "never" or (self.consent_screen == "auto" and client_type == "static")
        if not allowed_skip:
            return self._render_error_page(
                title="Consent required",
                message="Please approve client access on the consent page before continuing.",
                status_code=400,
            )
        return await self._begin_upstream_signin(claims, clear_consent_cookie=False)

    async def handle_consent(self, request: StarletteRequest) -> Response:
        """Render or process the per-client consent page."""
        method = request.method.upper()
        if method == "GET":
            return await self.handle_consent_get(request)
        if method == "POST":
            return await self.handle_consent_post(request)
        return self._render_error_page(
            title="Method not allowed",
            message="Only GET and POST are supported on the consent page.",
            status_code=405,
        )

    async def handle_consent_get(self, request: StarletteRequest) -> Response:
        """Render the zero-JS per-client consent page and set the SameSite=Lax HttpOnly CSRF cookie."""
        raw_state = request.query_params.get("state")
        claims, error_response = self._validate_consent_state(raw_state)
        if error_response is not None or claims is None or raw_state is None:
            return error_response or self._render_error_page(
                title="Invalid sign-in session",
                message="Please start sign-in again from your MCP client.",
                status_code=400,
            )

        redirect_uri = str(claims["redirect_uri"])
        parsed_redirect = urlparse(redirect_uri)
        redirect_host = parsed_redirect.netloc or parsed_redirect.hostname or redirect_uri
        client_type = str(claims.get("client_type") or "dcr")

        raw_name = claims.get("client_name")
        clean_name = raw_name.strip()[:_MAX_CLIENT_NAME_LEN] if isinstance(raw_name, str) and raw_name.strip() else ""
        escaped_host = html.escape(redirect_host, quote=True)
        escaped_uri = html.escape(redirect_uri, quote=True)
        escaped_server = html.escape(self.server_name, quote=True)

        client_details_html = ""
        if client_type == "cimd":
            raw_cimd_host = claims.get("cimd_host")
            escaped_cimd_host = html.escape(
                raw_cimd_host.strip() if isinstance(raw_cimd_host, str) and raw_cimd_host.strip() else redirect_host,
                quote=True,
            )
            name_part = f"<strong>{html.escape(clean_name, quote=True)}</strong> " if clean_name else "an MCP client "
            prompt_html = (
                f"Allow {name_part}from verified host <code>{escaped_cimd_host}</code> to access {escaped_server}?"
            )
            client_details_html = f'    <p class="note">Verified client ID host: <code>{escaped_cimd_host}</code></p>\n'
        elif client_type == "static":
            name_part = (
                f"<strong>{html.escape(clean_name, quote=True)}</strong>" if clean_name else "Configured MCP client"
            )
            prompt_html = f"Allow {name_part} (<code>{escaped_host}</code>) to access {escaped_server}?"
        else:
            # DCR clients are self-registered and unverified: anchor trust on server-verified redirect host.
            prompt_html = (
                f"Allow an <strong>unverified client</strong> redirecting to <code>{escaped_host}</code> "
                f"to access {escaped_server}?"
            )
            client_details_html = (
                '    <p class="unverified"><strong>Unverified client:</strong> This client registered dynamically. '
                f"Verify the callback host <code>{escaped_host}</code> before approving.</p>\n"
            )
            if clean_name:
                client_details_html += (
                    f'    <p class="note">Self-reported client name: {html.escape(clean_name, quote=True)}</p>\n'
                )

        loopback_warn_html = ""
        if is_loopback_http_uri(redirect_uri):
            loopback_warn_html = (
                '    <p class="warn"><strong>Localhost callback warning:</strong> '
                "Any app on this computer can use this callback. Approve only if you started "
                "this sign-in just now.</p>\n"
            )

        csrf_token = secrets.token_urlsafe(32)
        csrf_hash = self.keyring.hash_binding("csrf", csrf_token)
        style_nonce = secrets.token_urlsafe(16)
        escaped_state = html.escape(raw_state, quote=True)
        escaped_csrf_hash = html.escape(csrf_hash, quote=True)
        escaped_action = html.escape(CONSENT_PATH, quote=True)

        body = (
            "<!DOCTYPE html>\n"
            '<html lang="en">\n'
            "<head>\n"
            '  <meta charset="utf-8">\n'
            '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"  <title>Authorize {escaped_server}</title>\n"
            f'  <style nonce="{style_nonce}">'
            "body{font-family:system-ui,-apple-system,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1.25rem;"
            "color:#1f2937;line-height:1.5}"
            ".card{border:1px solid #d1d5db;border-radius:10px;padding:1.5rem;background:#fff}"
            "h1{font-size:1.25rem;margin-top:0}"
            "code{background:#f3f4f6;padding:0.1rem 0.35rem;border-radius:4px;word-break:break-all}"
            ".note{font-size:0.9rem;color:#4b5563}"
            ".unverified{font-size:0.9rem;color:#1e3a8a;background:#eff6ff;border:1px solid #93c5fd;"
            "border-radius:6px;padding:0.65rem 0.85rem}"
            ".warn{font-size:0.9rem;color:#92400e;background:#fffbeb;border:1px solid #fcd34d;"
            "border-radius:6px;padding:0.65rem 0.85rem}"
            ".actions{display:flex;gap:0.75rem;margin-top:1.25rem}"
            "button{padding:0.6rem 1.1rem;border-radius:6px;font-size:0.95rem;cursor:pointer;border:1px solid #d1d5db}"
            ".approve{background:#111827;color:#fff;border-color:#111827}"
            ".deny{background:#fff;color:#1f2937}"
            "</style>\n"
            "</head>\n"
            "<body>\n"
            '  <main class="card">\n'
            f"    <h1>Authorize {escaped_server}</h1>\n"
            f"    <p>{prompt_html}</p>\n"
            f"{client_details_html}"
            f'    <p class="note">Callback URL: <code>{escaped_uri}</code></p>\n'
            f"{loopback_warn_html}"
            '    <p class="note">Only approve if you personally started this connection. '
            "Next, you will sign in to confirm your account.</p>\n"
            f'    <form method="post" action="{escaped_action}">\n'
            f'      <input type="hidden" name="state" value="{escaped_state}">\n'
            f'      <input type="hidden" name="csrf_hash" value="{escaped_csrf_hash}">\n'
            '      <div class="actions">\n'
            '        <button class="approve" type="submit" name="decision" value="approve">'
            "Approve &amp; Continue</button>\n"
            '        <button class="deny" type="submit" name="decision" value="deny">Deny</button>\n'
            "      </div>\n"
            "    </form>\n"
            "  </main>\n"
            "</body>\n"
            "</html>\n"
        )
        response = HTMLResponse(
            content=body,
            status_code=200,
            headers=self._security_headers(style_nonce=style_nonce),
        )
        response.set_cookie(
            key=self.consent_cookie_name,
            value=csrf_token,
            max_age=STATE_TTL_SECONDS,
            path="/",
            secure=self.is_https,
            httponly=True,
            samesite="lax",
        )
        return response

    async def handle_consent_post(self, request: StarletteRequest) -> Response:
        """Verify CSRF cookie + signed consent state, then redirect upstream or return ``access_denied``."""
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            return self._render_error_page(
                title="Invalid request",
                message="Expected a standard form submission. Please start sign-in again from your MCP client.",
                status_code=400,
            )
        raw_body = await request.body()
        if len(raw_body) > _MAX_CONSENT_FORM_BYTES:
            return self._render_error_page(
                title="Request too large",
                message="The consent submission exceeded the maximum allowed size.",
                status_code=413,
            )
        try:
            parsed_form = parse_qs(raw_body.decode("utf-8"), keep_blank_values=True)
        except UnicodeDecodeError:
            return self._render_error_page(
                title="Invalid request",
                message="The consent submission could not be decoded. Please start sign-in again.",
                status_code=400,
            )

        raw_state = (parsed_form.get("state") or [""])[0]
        form_csrf_hash = (parsed_form.get("csrf_hash") or [""])[0]
        decision = (parsed_form.get("decision") or [""])[0].strip().lower()

        claims, error_response = self._validate_consent_state(raw_state)
        if error_response is not None or claims is None:
            return error_response or self._render_error_page(
                title="Sign-in session expired",
                message="This authorization request is invalid or has expired. Please start sign-in again.",
                status_code=400,
            )

        cookie_token = request.cookies.get(self.consent_cookie_name, "")
        if not self.keyring.verify_binding("csrf", cookie_token, form_csrf_hash):
            logger.warning("Consent submission rejected due to missing or mismatched CSRF cookie")
            return self._render_error_page(
                title="Session cookie missing",
                message=(
                    "Your browser did not send the consent session cookie. "
                    "Please make sure cookies are enabled and start sign-in again in the same browser."
                ),
                status_code=403,
            )

        redirect_uri = str(claims["redirect_uri"])
        client_state = claims.get("client_state")
        redirect_host = urlparse(redirect_uri).netloc or urlparse(redirect_uri).hostname or ""

        if decision == "deny":
            logger.info("Client consent denied for redirect_host=%s", redirect_host)
            await self._emit_event(
                "consent_denied",
                provider=self._provider_slug,
                client_id=str(claims["client_id"]),
                redirect_host=redirect_host,
            )
            target = construct_redirect_uri(
                redirect_uri,
                error="access_denied",
                error_description="User denied client authorization",
                state=client_state if isinstance(client_state, str) else None,
                iss=self.base_url,
            )
            deny_resp = RedirectResponse(url=target, status_code=302, headers=self._security_headers())
            self._clear_cookie(deny_resp, self.consent_cookie_name)
            return deny_resp

        if decision != "approve":
            return self._render_error_page(
                title="Invalid consent decision",
                message="Choose Approve or Deny to continue.",
                status_code=400,
            )

        logger.info(
            "Client consent approved for redirect_host=%s; redirecting to %s",
            redirect_host,
            self._provider_slug,
        )
        return await self._begin_upstream_signin(claims, clear_consent_cookie=True)

    async def handle_callback(self, request: StarletteRequest) -> Response:
        """Complete upstream sign-in, evaluate ``AccessPolicy``, and redirect authorization code to the client."""
        raw_state = request.query_params.get("state")
        if not raw_state:
            return self._render_error_page(
                title="Sign-in session missing",
                message=(
                    "The sign-in callback is missing its state parameter. "
                    "Please start sign-in again from your MCP client."
                ),
                status_code=400,
            )

        decoded = self.keyring.decode_jwt(
            raw_state,
            purpose="signin_state",
            issuer=self.base_url,
            require_exp=True,
        )
        if decoded is None:
            return self._render_error_page(
                title="Sign-in session expired",
                message=(
                    "Your sign-in session is invalid or has expired. Please start sign-in again from your MCP client."
                ),
                status_code=400,
            )
        state_claims, _ = decoded

        expected_binding = state_claims.get("browser_binding")
        signin_nonce = request.cookies.get(self.signin_cookie_name, "")
        if not isinstance(expected_binding, str) or not self.keyring.verify_binding(
            "browser_binding", signin_nonce, expected_binding
        ):
            logger.warning("Upstream callback rejected: sign-in state is not bound to this browser")
            return self._render_error_page(
                title="Start sign-in again in the same browser",
                message=(
                    "This sign-in was not started in this browser window (or cookies were cleared). "
                    "Please start sign-in again from your MCP client in the same browser."
                ),
                status_code=400,
            )

        redirect_uri = state_claims.get("redirect_uri")
        client_id = state_claims.get("client_id")
        client_state = state_claims.get("client_state")
        if (
            not isinstance(redirect_uri, str)
            or not isinstance(client_id, str)
            or not self._is_state_redirect_allowed(redirect_uri=redirect_uri, client_id=client_id)
        ):
            return self._render_error_page(
                title="Disallowed redirect URI",
                message="The callback URL in this sign-in session is not permitted by this server.",
                status_code=400,
            )

        def _client_error_redirect(error: str, description: str) -> RedirectResponse:
            target = construct_redirect_uri(
                redirect_uri,
                error=error,
                error_description=description,
                state=client_state if isinstance(client_state, str) else None,
                iss=self.base_url,
            )
            resp = RedirectResponse(url=target, status_code=302, headers=self._security_headers())
            self._clear_cookie(resp, self.signin_cookie_name)
            return resp

        upstream_error = request.query_params.get("error")
        upstream_code = request.query_params.get("code")
        if upstream_error or not upstream_code:
            logger.warning("Upstream sign-in did not complete (provider returned error or no code)")
            return _client_error_redirect("access_denied", "Sign-in was cancelled or failed")

        upstream_verifier = state_claims.get("upstream_pkce_verifier")
        upstream_nonce = state_claims.get("upstream_nonce")
        try:
            identity = await self.identity_provider.exchange_code(
                code=upstream_code,
                redirect_uri=self.upstream_redirect_uri,
                code_verifier=upstream_verifier if isinstance(upstream_verifier, str) else None,
                nonce=upstream_nonce if isinstance(upstream_nonce, str) else None,
            )
        except GoogleAccessDeniedError as err:
            logger.warning("Upstream provider denied sign-in: %s", err)
            await self._emit_event(
                "sign_in_denied",
                provider=self._provider_slug,
                client_id=client_id,
                reason=str(err),
            )
            return _client_error_redirect("access_denied", str(err))
        except (IdentityVerificationError, Exception):
            logger.warning("Upstream identity verification failed for provider=%s", self._provider_slug)
            return _client_error_redirect("server_error", "Failed to verify upstream identity")

        try:
            decision = await self._evaluate_policy("sign_in", identity)
        except (PolicyUnavailableError, Exception):
            logger.warning(
                "AccessPolicy sign-in check failed for email_hash=%s",
                self.email_log_id(identity.email),
            )
            return _client_error_redirect("server_error", "Authorization service temporarily unavailable")

        email_hash = self.email_log_id(identity.email)
        if not decision.allowed:
            logger.warning("Sign-in denied for email_hash=%s", email_hash)
            await self._emit_event(
                "sign_in_denied",
                provider=identity.provider,
                client_id=client_id,
                email_hash=email_hash,
                subject=identity.subject,
                reason=decision.reason,
            )
            return _client_error_redirect(
                "access_denied",
                decision.reason or "This account is not authorized for this server",
            )

        requested_scopes = list(state_claims.get("scopes") or [])
        effective_scopes = self._compute_effective_scopes(requested_scopes, decision)
        if any(req not in effective_scopes for req in self.required_scopes):
            logger.warning("Sign-in denied: required scopes missing for email_hash=%s", email_hash)
            await self._emit_event(
                "sign_in_denied",
                provider=identity.provider,
                client_id=client_id,
                email_hash=email_hash,
                subject=identity.subject,
                reason="Required scope not granted",
            )
            return _client_error_redirect("access_denied", "Required scope was not granted for this account")

        if _policy_logs_unpinned_subject(self.policy):
            logger.info("Sign-in approved for email_hash=%s subject=%s", email_hash, identity.subject)
        else:
            logger.info("Sign-in approved for email_hash=%s", email_hash)

        await self._emit_event(
            "sign_in_allowed",
            provider=identity.provider,
            client_id=client_id,
            email_hash=email_hash,
            subject=identity.subject,
        )

        code_payload: dict[str, Any] = {
            "client_id": client_id,
            "provider": identity.provider,
            "sub": identity.subject,
            "email": identity.email,
            "email_verified": identity.email_verified,
            "name": identity.name,
            "domain": identity.domain,
            "auth_time": int(self._clock()),
            "code_challenge": state_claims["code_challenge"],
            "redirect_uri": redirect_uri,
            "redirect_uri_provided_explicitly": bool(state_claims.get("redirect_uri_provided_explicitly", True)),
            "scopes": effective_scopes,
            "resource": state_claims.get("resource") or self.resource_server_url,
        }
        if decision.extra_claims:
            code_payload["extra_claims"] = dict(decision.extra_claims)

        auth_code_jwt = self.keyring.encode_jwt(
            code_payload,
            purpose="code",
            issuer=self.base_url,
            ttl_seconds=AUTH_CODE_TTL_SECONDS,
        )
        target = construct_redirect_uri(
            redirect_uri,
            code=auth_code_jwt,
            state=client_state if isinstance(client_state, str) else None,
            iss=self.base_url,
        )
        ok_resp = RedirectResponse(url=target, status_code=302, headers=self._security_headers())
        self._clear_cookie(ok_resp, self.signin_cookie_name)
        return ok_resp
