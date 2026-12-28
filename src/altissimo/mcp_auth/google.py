"""Built-in Google OAuth 2.0 / OIDC identity provider (requires the ``[google]`` extra)."""

from __future__ import annotations

import hmac
import json
import logging
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import anyio
import httpx

from altissimo.mcp_auth.types import Identity, IdentityAccessDeniedError, IdentityVerificationError

logger = logging.getLogger("altissimo.mcp_auth")

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
_GOOGLE_ISSUERS = frozenset({"accounts.google.com", "https://accounts.google.com"})
_TOKEN_TIMEOUT_SECONDS = 15.0

GoogleIdTokenVerifier = Callable[[str, str], Mapping[str, Any]]


class GoogleAccessDeniedError(IdentityAccessDeniedError):
    """Raised when a Google account fails verification checks that should return ``access_denied``."""


def _import_google_auth() -> tuple[Any, Any]:
    try:
        from google.auth.transport import requests as google_requests
        from google.oauth2 import id_token as google_id_token
    except ImportError as err:
        raise ImportError(
            'GoogleIdentityProvider requires the google extra. Install with: pip install "altissimo-mcp-auth[google]"'
        ) from err
    return google_id_token, google_requests


def verify_google_id_token_default(raw_id_token: str, google_client_id: str) -> Mapping[str, Any]:
    """Verify a Google ID token signature, issuer, audience, and expiry via ``google-auth``."""
    google_id_token, google_requests = _import_google_auth()
    claims: Mapping[str, Any] = google_id_token.verify_oauth2_token(
        raw_id_token,
        google_requests.Request(),
        audience=google_client_id,
    )
    issuer = claims.get("iss")
    if issuer not in _GOOGLE_ISSUERS:
        raise ValueError("Unexpected Google ID token issuer")
    return claims


class GoogleIdentityProvider:
    """Google OAuth 2.0 identity provider backed by ``google-auth``.

    Pins ``name == "google"`` so the callback path is always ``/oauth/google/callback``.

    Args:
        client_id: Google OAuth 2.0 Web Client ID.
        client_secret: Google OAuth 2.0 Web Client secret.
        prompt: Optional Google ``prompt`` parameter (defaults to ``"select_account"``).
        hosted_domain: Optional Google ``hd`` login hint.
        enforce_hd_for_domains: Domains for which an ``@domain`` email MUST carry a matching
            Google Workspace ``hd`` claim, without blocking external collaborator domains.
        verify_id_token: Optional custom verifier ``(raw_id_token, client_id) -> claims``
            for testing without network calls or monkeypatching.
        transport: Optional ``httpx.AsyncBaseTransport`` for testing token exchange without monkeypatching.

    Raises:
        ImportError: if ``verify_id_token`` is omitted and ``google-auth`` is not installed.
        ValueError: if ``client_id`` or ``client_secret`` is empty.
    """

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        prompt: str | None = "select_account",
        hosted_domain: str | None = None,
        enforce_hd_for_domains: Iterable[str] = (),
        verify_id_token: GoogleIdTokenVerifier | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not isinstance(client_id, str) or not client_id.strip():
            raise ValueError("GoogleIdentityProvider requires a non-empty client_id")
        if not isinstance(client_secret, str) or not client_secret.strip():
            raise ValueError("GoogleIdentityProvider requires a non-empty client_secret")

        if verify_id_token is None:
            _import_google_auth()
            self._verify_id_token: GoogleIdTokenVerifier = verify_google_id_token_default
        else:
            self._verify_id_token = verify_id_token

        self.client_id = client_id.strip()
        self.client_secret = client_secret.strip()
        self.prompt = prompt
        self.hosted_domain = hosted_domain.strip().lower() if hosted_domain and hosted_domain.strip() else None
        self.enforce_hd_for_domains: frozenset[str] = frozenset(
            d.strip().lower().lstrip("@") for d in enforce_hd_for_domains if isinstance(d, str) and d.strip()
        )
        self._transport = transport

    @property
    def name(self) -> str:
        """Pinned provider slug (``"google"``) producing ``/oauth/google/callback``."""
        return "google"

    @classmethod
    def from_client_secret_json(
        cls,
        raw_json: str | Path,
        *,
        prompt: str | None = "select_account",
        hosted_domain: str | None = None,
        enforce_hd_for_domains: Iterable[str] = (),
        verify_id_token: GoogleIdTokenVerifier | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> GoogleIdentityProvider:
        """Create a ``GoogleIdentityProvider`` from a Google Cloud Console ``"web"`` JSON string or file path.

        Raises:
            ValueError: if the JSON is malformed or missing ``web.client_id`` / ``web.client_secret``.
        """
        content = raw_json.read_text(encoding="utf-8") if isinstance(raw_json, Path) else raw_json
        try:
            parsed = json.loads(content)
        except ValueError as err:
            raise ValueError("Invalid Google OAuth client secret JSON") from err
        if not isinstance(parsed, dict) or not isinstance(parsed.get("web"), dict):
            raise ValueError('Google OAuth client secret JSON must contain a top-level "web" object')
        web = parsed["web"]
        client_id = web.get("client_id")
        client_secret = web.get("client_secret")
        if not isinstance(client_id, str) or not client_id.strip():
            raise ValueError('Google OAuth client secret JSON is missing "web.client_id"')
        if not isinstance(client_secret, str) or not client_secret.strip():
            raise ValueError('Google OAuth client secret JSON is missing "web.client_secret"')
        return cls(
            client_id=client_id,
            client_secret=client_secret,
            prompt=prompt,
            hosted_domain=hosted_domain,
            enforce_hd_for_domains=enforce_hd_for_domains,
            verify_id_token=verify_id_token,
            transport=transport,
        )

    async def build_authorize_url(
        self,
        *,
        state: str,
        redirect_uri: str,
        code_challenge: str | None = None,
        nonce: str | None = None,
    ) -> str:
        """Build the Google OAuth 2.0 authorization URL with PKCE ``S256`` and ``nonce``."""
        params: dict[str, str] = {
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email",
            "state": state,
        }
        if self.prompt:
            params["prompt"] = self.prompt
        if self.hosted_domain:
            params["hd"] = self.hosted_domain
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"
        if nonce:
            params["nonce"] = nonce
        return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"

    async def exchange_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
        nonce: str | None = None,
    ) -> Identity:
        """Exchange a Google authorization code, verify the ID token, and return an ``Identity``."""
        form: dict[str, str] = {
            "code": code,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }
        if code_verifier:
            form["code_verifier"] = code_verifier

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                follow_redirects=False,
                trust_env=False,
                timeout=httpx.Timeout(_TOKEN_TIMEOUT_SECONDS),
            ) as http:
                token_resp = await http.post(
                    GOOGLE_TOKEN_URL,
                    data=form,
                    headers={"Accept": "application/json"},
                )
        except httpx.HTTPError as err:
            logger.warning("Google token exchange failed: network error")
            raise IdentityVerificationError("Failed to contact Google token endpoint") from err

        if token_resp.status_code != 200:
            logger.warning("Google token exchange failed with HTTP %d", token_resp.status_code)
            raise IdentityVerificationError("Failed to complete Google sign-in")

        try:
            token_data = token_resp.json()
        except ValueError as err:
            raise IdentityVerificationError("Invalid JSON from Google token endpoint") from err

        raw_id_token = token_data.get("id_token") if isinstance(token_data, dict) else None
        if not isinstance(raw_id_token, str) or not raw_id_token:
            raise IdentityVerificationError("Google response did not include an id_token")

        try:
            id_claims = await anyio.to_thread.run_sync(self._verify_id_token, raw_id_token, self.client_id)
        except Exception as err:
            logger.warning("Google ID token verification failed")
            raise IdentityVerificationError("Failed to verify Google identity") from err

        if not isinstance(id_claims, Mapping):
            raise IdentityVerificationError("Google ID token verifier returned invalid claims")

        issuer = id_claims.get("iss")
        if issuer not in _GOOGLE_ISSUERS:
            raise IdentityVerificationError("Unexpected Google ID token issuer")

        if nonce is not None:
            token_nonce = id_claims.get("nonce")
            if not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce, nonce):
                raise IdentityVerificationError("Google ID token nonce mismatch")

        raw_sub = id_claims.get("sub")
        if not isinstance(raw_sub, str) or not raw_sub.strip():
            raise IdentityVerificationError("Google ID token missing sub claim")

        raw_email = id_claims.get("email")
        normalized_email = raw_email.strip().lower() if isinstance(raw_email, str) and raw_email.strip() else None
        email_verified = id_claims.get("email_verified") is True
        if not email_verified:
            raise GoogleAccessDeniedError("Google account email is not verified")

        raw_hd = id_claims.get("hd")
        domain = raw_hd.strip().lower() if isinstance(raw_hd, str) and raw_hd.strip() else None

        if normalized_email and "@" in normalized_email and self.enforce_hd_for_domains:
            email_domain = normalized_email.rsplit("@", 1)[1]
            if email_domain in self.enforce_hd_for_domains and domain != email_domain:
                raise GoogleAccessDeniedError(f"Accounts on {email_domain} must belong to the Workspace domain")

        raw_name = id_claims.get("name")
        name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None

        return Identity(
            provider=self.name,
            subject=raw_sub.strip(),
            email=normalized_email,
            email_verified=True,
            name=name,
            domain=domain,
            claims=dict(id_claims),
        )
