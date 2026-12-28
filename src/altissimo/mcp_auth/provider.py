"""Internal MCP ``OAuthAuthorizationServerProvider`` implementation."""

from __future__ import annotations

import hmac
import logging
import secrets
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl, TypeAdapter

from altissimo.mcp_auth.cimd import CIMDClientInformation, StaticClientInformation
from altissimo.mcp_auth.config import (
    CONSENT_PATH,
    MAX_ACCESS_TOKEN_BYTES,
    MAX_CLIENT_ID_JWT_BYTES,
    MAX_CLIENT_NAME_LEN,
    MAX_DCR_REDIRECT_URIS,
    MAX_DCR_SCOPE_LEN,
    MAX_DCR_URI_LEN,
    START_PATH,
    STATE_TTL_SECONDS,
    normalize_resource_url,
)
from altissimo.mcp_auth.context import MCPAccessToken
from altissimo.mcp_auth.crypto import client_id_digest
from altissimo.mcp_auth.http import REQUEST_USER_AGENT
from altissimo.mcp_auth.stores import StatelessRefreshTokenStore
from altissimo.mcp_auth.types import FamilyAlreadyExistsError, Identity, PolicyUnavailableError, TokenSizeError

if TYPE_CHECKING:
    from collections.abc import Mapping

    from altissimo.mcp_auth.server import MCPAuth

logger = logging.getLogger("altissimo.mcp_auth")

_ANY_URL_ADAPTER: TypeAdapter[AnyUrl] = TypeAdapter(AnyUrl)


class _OAuthServerProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """Internal MCP ``OAuthAuthorizationServerProvider`` driven by ``MCPAuth``."""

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
        if len(uris) > MAX_DCR_REDIRECT_URIS:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description=f"At most {MAX_DCR_REDIRECT_URIS} redirect_uris are permitted",
            )

        if client_info.client_name is not None and len(client_info.client_name) > MAX_CLIENT_NAME_LEN:
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description=f"client_name must be at most {MAX_CLIENT_NAME_LEN} characters",
            )
        if client_info.scope is not None and len(client_info.scope) > MAX_DCR_SCOPE_LEN:
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description=f"scope must be at most {MAX_DCR_SCOPE_LEN} characters",
            )

        for uri in uris:
            if len(str(uri)) > MAX_DCR_URI_LEN:
                raise RegistrationError(
                    error="invalid_redirect_uri",
                    error_description=f"Each redirect_uri must be at most {MAX_DCR_URI_LEN} characters",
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
                max_bytes=MAX_CLIENT_ID_JWT_BYTES,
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

        # Static clients take priority even when client_id is an https:// URL.
        static_client = self._auth._static_clients_by_id.get(client_id)
        if static_client is not None:
            return StaticClientInformation.from_static_client(static_client, default_scope=default_scope)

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

        # Keep previously signed DCR JWTs resolvable even when POST /register is disabled (dcr_enabled=False).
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
        # Derive client_secret from verifying_key so key removal revokes that client.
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
        # Never bind to None when resource is omitted; bind to canonical resource_server_url.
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

        skip_consent = (
            self._auth.consent_screen == "never"
            and (client_type == "static" or self._auth._allow_unconsented_dynamic_clients)
        ) or (self._auth.consent_screen == "auto" and client_type == "static")
        if skip_consent:
            return f"{self._auth.base_url}{START_PATH}?{urlencode({'state': consent_jwt})}"
        return f"{self._auth.base_url}{CONSENT_PATH}?{urlencode({'state': consent_jwt})}"

    def _open_auth_code(self, client_id: str, authorization_code: str) -> dict[str, Any] | None:
        opened = self._auth.keyring.open_token(
            authorization_code,
            purpose="code",
            issuer=self._auth.base_url,
            require_exp=True,
        )
        if opened is None:
            return None
        claims, _ = opened
        cid_hash = claims.get("cid_sha256")
        if not isinstance(cid_hash, str) or not hmac.compare_digest(cid_hash, client_id_digest(client_id)):
            return None
        return claims

    async def load_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: str,
    ) -> AuthorizationCode | None:
        claims = self._open_auth_code(client.client_id, authorization_code)
        if claims is None:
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
                max_bytes=MAX_ACCESS_TOKEN_BYTES,
            )
        except TokenSizeError:
            logger.warning(
                "Refused oversized access token (>%d bytes) for email_hash=%s",
                MAX_ACCESS_TOKEN_BYTES,
                self._auth.email_log_id(identity.email),
            )
            raise

        # Refresh tokens omit extra_claims so AccessPolicy recomputes them fresh on every refresh.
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
        claims = self._open_auth_code(client.client_id, authorization_code.code)
        if claims is None:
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

        # Evaluate AccessPolicy before rotating so transient 503 outages do not burn the refresh token.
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
