"""Generic OpenID Connect (OIDC Core 1.0) identity provider with Discovery and JWKS rotation."""

from __future__ import annotations

import hmac
import json
import logging
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlparse

import httpx
import jwt

from altissimo.mcp_auth.identity import validate_provider_name
from altissimo.mcp_auth.types import Identity, IdentityVerificationError

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

logger = logging.getLogger("altissimo.mcp_auth")

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_ASYMMETRIC_ALGS = frozenset({"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"})
_DEFAULT_ALLOWED_ALGS: tuple[str, ...] = ("RS256", "ES256", "PS256")
_DISCOVERY_MAX_BYTES = 256 * 1024
_JWKS_MAX_BYTES = 512 * 1024
_TOKEN_MAX_BYTES = 256 * 1024
_HTTP_TIMEOUT_SECONDS = 10.0
_JWKS_CACHE_MIN_TTL_SECONDS = 300
_JWKS_CACHE_DEFAULT_TTL_SECONDS = 3600
_JWKS_CACHE_MAX_TTL_SECONDS = 86400


def _parse_jwks_cache_ttl(cache_control: str | None, *, default_ttl: int) -> int:
    if not cache_control:
        return default_ttl
    directives = [part.strip().lower() for part in cache_control.split(",") if part.strip()]
    if any(d in ("no-store", "no-cache") for d in directives):
        return _JWKS_CACHE_MIN_TTL_SECONDS
    for directive in directives:
        if directive.startswith("max-age="):
            raw_val = directive.split("=", 1)[1].strip().strip('"')
            try:
                parsed = int(raw_val)
            except ValueError:
                return default_ttl
            return max(_JWKS_CACHE_MIN_TTL_SECONDS, min(_JWKS_CACHE_MAX_TTL_SECONDS, parsed))
    return default_ttl


def _validate_oidc_url(raw: str, *, allow_loopback_http: bool, name: str) -> str:
    cleaned = raw.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("https", "http") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Invalid {name} {raw!r}: expected an https:// URL")
    if parsed.query or parsed.fragment or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Invalid {name} {raw!r}: query, fragment, and userinfo are not allowed")
    if parsed.scheme == "http" and (not allow_loopback_http or parsed.hostname not in _LOOPBACK_HOSTS):
        raise ValueError(f"{name} must use https:// (http:// is only allowed on loopback)")
    return cleaned


@dataclass(frozen=True)
class _OIDCDiscovery:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str


class OIDCIdentityProvider:
    """Generic OIDC Discovery + JWKS identity provider for Okta, Auth0, Entra ID, Cognito, Keycloak, etc.

    Enforces full OIDC Core 1.0 §3.1.3.7 ID token validation, asymmetric-only signature algorithms,
    rate-limited JWKS refresh on unknown ``kid``, upstream PKCE ``S256`` + ``nonce``, and never
    defaults a missing or non-boolean ``email_verified`` claim to ``True``.

    Args:
        issuer_url: OIDC issuer URL (``https://...``, or loopback ``http://`` for local testing).
        client_id: OIDC client ID.
        client_secret: Optional OIDC client secret (confidential upstream clients).
        name: Provider slug used in ``/oauth/<name>/callback`` (defaults to ``"oidc"``).
        scopes: Upstream OIDC scopes (defaults to ``("openid", "email")``).
        allowed_algorithms: Asymmetric JWS algorithms accepted for ID tokens.
        clock_skew_seconds: Clock skew leeway for ``exp`` / ``iat`` / ``nbf`` checks (default 60s).
        jwks_refresh_min_interval_seconds: Minimum interval between JWKS refreshes on unknown ``kid``.
        extra_authorize_params: Optional extra query params passed to the upstream authorize endpoint.
        transport: Optional ``httpx.AsyncBaseTransport`` for monkeypatch-free testing.
        clock: Optional ``() -> float`` epoch clock for deterministic tests.
    """

    def __init__(
        self,
        *,
        issuer_url: str,
        client_id: str,
        client_secret: str | None = None,
        name: str = "oidc",
        scopes: Sequence[str] = ("openid", "email"),
        allowed_algorithms: Sequence[str] = _DEFAULT_ALLOWED_ALGS,
        clock_skew_seconds: int = 60,
        jwks_refresh_min_interval_seconds: float = 30.0,
        jwks_cache_ttl_seconds: int = _JWKS_CACHE_DEFAULT_TTL_SECONDS,
        extra_authorize_params: Mapping[str, str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._name = validate_provider_name(name)
        validated_issuer = _validate_oidc_url(issuer_url, allow_loopback_http=True, name="issuer_url").rstrip("/")
        self.issuer_url = validated_issuer
        self._allow_loopback_http = urlparse(validated_issuer).scheme == "http"

        if not isinstance(client_id, str) or not client_id.strip():
            raise ValueError("OIDCIdentityProvider requires a non-empty client_id")
        self.client_id = client_id.strip()
        self.client_secret = client_secret.strip() if isinstance(client_secret, str) and client_secret.strip() else None

        cleaned_scopes = tuple(dict.fromkeys(s.strip() for s in scopes if isinstance(s, str) and s.strip()))
        if "openid" not in cleaned_scopes:
            raise ValueError("OIDCIdentityProvider scopes must include 'openid'")
        self.scopes = cleaned_scopes

        algs = tuple(dict.fromkeys(allowed_algorithms))
        if not algs:
            raise ValueError("OIDCIdentityProvider requires at least one allowed asymmetric algorithm")
        disallowed = [alg for alg in algs if alg not in _ASYMMETRIC_ALGS]
        if disallowed:
            raise ValueError(
                f"Disallowed OIDC ID token algorithms {disallowed!r}; only asymmetric algorithms "
                f"({sorted(_ASYMMETRIC_ALGS)}) are permitted"
            )
        self.allowed_algorithms = frozenset(algs)

        if clock_skew_seconds < 0 or clock_skew_seconds > 300:
            raise ValueError("clock_skew_seconds must be between 0 and 300")
        self.clock_skew_seconds = clock_skew_seconds
        self.jwks_refresh_min_interval_seconds = max(0.0, float(jwks_refresh_min_interval_seconds))
        if not (_JWKS_CACHE_MIN_TTL_SECONDS <= jwks_cache_ttl_seconds <= _JWKS_CACHE_MAX_TTL_SECONDS):
            raise ValueError(
                f"jwks_cache_ttl_seconds must be between {_JWKS_CACHE_MIN_TTL_SECONDS} "
                f"and {_JWKS_CACHE_MAX_TTL_SECONDS}"
            )
        self.jwks_cache_ttl_seconds = jwks_cache_ttl_seconds
        self.extra_authorize_params = dict(extra_authorize_params or {})
        self._transport = transport
        self._clock = clock or time.time

        self._discovery: _OIDCDiscovery | None = None
        self._jwks_keys: list[dict[str, Any]] | None = None
        self._jwks_fetched_at: float | None = None
        self._jwks_expires_at: float | None = None

    @property
    def name(self) -> str:
        """Provider slug used in ``/oauth/<name>/callback``."""
        return self._name

    def _http_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(_HTTP_TIMEOUT_SECONDS),
        )

    async def _fetch_json_bounded(self, url: str, *, max_bytes: int, label: str) -> tuple[dict[str, Any], str | None]:
        chunks: list[bytes] = []
        cache_control: str | None = None
        try:
            async with (
                self._http_client() as http,
                http.stream("GET", url, headers={"Accept": "application/json"}) as resp,
            ):
                if resp.status_code != 200:
                    logger.warning("OIDC %s fetch failed with HTTP %d", label, resp.status_code)
                    raise IdentityVerificationError(f"Failed to fetch OIDC {label}")
                cache_control = resp.headers.get("cache-control")
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        logger.warning("OIDC %s response exceeded max size", label)
                        raise IdentityVerificationError(f"OIDC {label} response too large")
                    chunks.append(chunk)
        except IdentityVerificationError:
            raise
        except httpx.HTTPError as err:
            logger.warning("OIDC %s fetch failed: network error", label)
            raise IdentityVerificationError(f"Failed to fetch OIDC {label}") from err

        try:
            data = json.loads(b"".join(chunks).decode("utf-8"))
        except (ValueError, RecursionError) as err:
            raise IdentityVerificationError(f"Invalid JSON in OIDC {label}") from err
        if not isinstance(data, dict):
            raise IdentityVerificationError(f"OIDC {label} must be a JSON object")
        return data, cache_control

    async def _get_discovery(self) -> _OIDCDiscovery:
        if self._discovery is not None:
            return self._discovery

        discovery_url = f"{self.issuer_url}/.well-known/openid-configuration"
        data, _ = await self._fetch_json_bounded(discovery_url, max_bytes=_DISCOVERY_MAX_BYTES, label="discovery")

        doc_issuer = data.get("issuer")
        if not isinstance(doc_issuer, str) or doc_issuer.rstrip("/") != self.issuer_url:
            raise IdentityVerificationError("OIDC discovery document issuer mismatch")

        auth_ep = data.get("authorization_endpoint")
        token_ep = data.get("token_endpoint")
        jwks_uri = data.get("jwks_uri")
        if not all(isinstance(v, str) and v.strip() for v in (auth_ep, token_ep, jwks_uri)):
            raise IdentityVerificationError("OIDC discovery document missing required endpoints")

        try:
            validated_auth = _validate_oidc_url(
                str(auth_ep), allow_loopback_http=self._allow_loopback_http, name="authorization_endpoint"
            )
            validated_token = _validate_oidc_url(
                str(token_ep), allow_loopback_http=self._allow_loopback_http, name="token_endpoint"
            )
            validated_jwks = _validate_oidc_url(
                str(jwks_uri), allow_loopback_http=self._allow_loopback_http, name="jwks_uri"
            )
        except ValueError as err:
            raise IdentityVerificationError(str(err)) from err

        self._discovery = _OIDCDiscovery(
            issuer=doc_issuer,
            authorization_endpoint=validated_auth,
            token_endpoint=validated_token,
            jwks_uri=validated_jwks,
        )
        return self._discovery

    async def _fetch_jwks(self, jwks_uri: str) -> list[dict[str, Any]]:
        data, cache_control = await self._fetch_json_bounded(jwks_uri, max_bytes=_JWKS_MAX_BYTES, label="jwks")
        keys = data.get("keys")
        if not isinstance(keys, list) or not all(isinstance(k, dict) for k in keys):
            raise IdentityVerificationError("OIDC JWKS document missing valid 'keys' list")
        now = self._clock()
        ttl = _parse_jwks_cache_ttl(cache_control, default_ttl=self.jwks_cache_ttl_seconds)
        self._jwks_keys = keys
        self._jwks_fetched_at = now
        self._jwks_expires_at = now + ttl
        return keys

    def _select_jwk(self, keys: list[dict[str, Any]], *, kid: str | None) -> dict[str, Any] | None:
        if kid is not None:
            for key in keys:
                if key.get("kid") == kid and key.get("use", "sig") == "sig":
                    return key
            return None
        sig_keys = [k for k in keys if k.get("use", "sig") == "sig"]
        return sig_keys[0] if len(sig_keys) == 1 else None

    async def _resolve_signing_jwk(self, jwks_uri: str, *, kid: str | None) -> dict[str, Any]:
        now = self._clock()
        cache_expired = self._jwks_expires_at is None or now >= self._jwks_expires_at
        if self._jwks_keys is None or cache_expired:
            keys = await self._fetch_jwks(jwks_uri)
        else:
            keys = self._jwks_keys

        jwk_dict = self._select_jwk(keys, kid=kid)
        if jwk_dict is not None:
            return jwk_dict

        # Rate-limited refresh on unknown kid to support IdP key rotation without DoS amplification.
        now = self._clock()
        if self._jwks_fetched_at is None or (now - self._jwks_fetched_at) >= self.jwks_refresh_min_interval_seconds:
            keys = await self._fetch_jwks(jwks_uri)
            jwk_dict = self._select_jwk(keys, kid=kid)
            if jwk_dict is not None:
                return jwk_dict

        raise IdentityVerificationError("No matching OIDC signing key found in JWKS")

    async def build_authorize_url(
        self,
        *,
        state: str,
        redirect_uri: str,
        code_challenge: str | None = None,
        nonce: str | None = None,
    ) -> str:
        """Build the upstream OIDC authorization URL using discovery metadata."""
        discovery = await self._get_discovery()
        params: dict[str, str] = {
            **self.extra_authorize_params,
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(self.scopes),
            "state": state,
        }
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"
        if nonce:
            params["nonce"] = nonce
        return f"{discovery.authorization_endpoint}?{urlencode(params)}"

    def _verify_id_token_claims(
        self,
        raw_id_token: str,
        *,
        jwk_dict: dict[str, Any],
        alg: str,
        expected_issuer: str,
        expected_nonce: str | None,
    ) -> dict[str, Any]:
        jwk_alg = jwk_dict.get("alg")
        if isinstance(jwk_alg, str) and jwk_alg and jwk_alg != alg:
            raise IdentityVerificationError("OIDC ID token algorithm does not match JWK alg")

        try:
            signing_key = jwt.PyJWK.from_dict(jwk_dict).key
            claims: dict[str, Any] = jwt.decode(
                raw_id_token,
                signing_key,
                algorithms=[alg],
                options={
                    "verify_signature": True,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                    "verify_aud": False,
                    "verify_iss": False,
                },
            )
        except Exception as err:
            raise IdentityVerificationError("OIDC ID token signature verification failed") from err

        # OIDC Core 1.0 §3.1.3.7 claim validation.
        if claims.get("iss") != expected_issuer:
            raise IdentityVerificationError("OIDC ID token issuer mismatch")

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise IdentityVerificationError("OIDC ID token missing sub claim")

        aud = claims.get("aud")
        if isinstance(aud, str):
            aud_list = [aud]
        elif isinstance(aud, list) and all(isinstance(a, str) for a in aud):
            aud_list = aud
        else:
            raise IdentityVerificationError("OIDC ID token missing valid aud claim")

        if self.client_id not in aud_list:
            raise IdentityVerificationError("OIDC ID token audience mismatch")

        azp = claims.get("azp")
        if len(aud_list) > 1:
            if not isinstance(azp, str) or azp != self.client_id:
                raise IdentityVerificationError("OIDC ID token with multiple audiences requires matching azp")
        elif azp is not None and (not isinstance(azp, str) or azp != self.client_id):
            raise IdentityVerificationError("OIDC ID token azp mismatch")

        now = self._clock()
        skew = self.clock_skew_seconds

        exp = claims.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool) or (now - skew) >= exp:
            raise IdentityVerificationError("OIDC ID token is expired or missing exp")

        iat = claims.get("iat")
        if not isinstance(iat, (int, float)) or isinstance(iat, bool) or iat > (now + skew):
            raise IdentityVerificationError("OIDC ID token has invalid or future iat")

        if "nbf" in claims:
            nbf = claims["nbf"]
            if not isinstance(nbf, (int, float)) or isinstance(nbf, bool) or nbf > (now + skew):
                raise IdentityVerificationError("OIDC ID token is not yet valid (nbf)")

        if expected_nonce is not None:
            token_nonce = claims.get("nonce")
            if not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce, expected_nonce):
                raise IdentityVerificationError("OIDC ID token nonce mismatch")

        return claims

    async def exchange_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
        nonce: str | None = None,
    ) -> Identity:
        """Exchange the upstream OIDC authorization code and validate the returned ID token."""
        discovery = await self._get_discovery()
        form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": self.client_id,
        }
        if self.client_secret is not None:
            form["client_secret"] = self.client_secret
        if code_verifier:
            form["code_verifier"] = code_verifier

        chunks: list[bytes] = []
        try:
            async with (
                self._http_client() as http,
                http.stream(
                    "POST",
                    discovery.token_endpoint,
                    data=form,
                    headers={"Accept": "application/json"},
                ) as resp,
            ):
                if resp.status_code != 200:
                    logger.warning("OIDC token exchange failed with HTTP %d", resp.status_code)
                    raise IdentityVerificationError("Failed to complete OIDC sign-in")
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > _TOKEN_MAX_BYTES:
                        raise IdentityVerificationError("OIDC token response too large")
                    chunks.append(chunk)
        except IdentityVerificationError:
            raise
        except httpx.HTTPError as err:
            logger.warning("OIDC token exchange failed: network error")
            raise IdentityVerificationError("Failed to contact OIDC token endpoint") from err

        try:
            token_data = json.loads(b"".join(chunks).decode("utf-8"))
        except (ValueError, RecursionError) as err:
            raise IdentityVerificationError("Invalid JSON from OIDC token endpoint") from err

        raw_id_token = token_data.get("id_token") if isinstance(token_data, dict) else None
        if not isinstance(raw_id_token, str) or not raw_id_token:
            raise IdentityVerificationError("OIDC token response did not include an id_token")

        try:
            header = jwt.get_unverified_header(raw_id_token)
        except jwt.PyJWTError as err:
            raise IdentityVerificationError("Malformed OIDC ID token header") from err

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in self.allowed_algorithms:
            raise IdentityVerificationError(f"Disallowed OIDC ID token algorithm: {alg!r}")

        raw_kid = header.get("kid")
        kid = raw_kid if isinstance(raw_kid, str) and raw_kid else None
        jwk_dict = await self._resolve_signing_jwk(discovery.jwks_uri, kid=kid)

        claims = self._verify_id_token_claims(
            raw_id_token,
            jwk_dict=jwk_dict,
            alg=alg,
            expected_issuer=discovery.issuer,
            expected_nonce=nonce,
        )

        # Never default a missing or non-boolean email_verified claim to True.
        email_verified = claims.get("email_verified") is True
        raw_email = claims.get("email")
        email = raw_email if isinstance(raw_email, str) and raw_email.strip() else None
        raw_name = claims.get("name")
        name = raw_name if isinstance(raw_name, str) and raw_name.strip() else None
        raw_hd = claims.get("hd")
        domain = raw_hd if isinstance(raw_hd, str) and raw_hd.strip() else None

        return Identity(
            provider=self._name,
            subject=str(claims["sub"]).strip(),
            email=email,
            email_verified=email_verified,
            name=name,
            domain=domain,
            claims=claims,
        )
