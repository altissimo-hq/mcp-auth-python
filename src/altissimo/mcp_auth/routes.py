"""OAuth browser route handlers (consent, upstream start, upstream callback)."""

from __future__ import annotations

import inspect
import logging
import secrets
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

from mcp.server.auth.provider import construct_redirect_uri
from pydantic import AnyUrl, TypeAdapter
from starlette.responses import RedirectResponse, Response

from altissimo.mcp_auth.cimd import StaticClientInformation
from altissimo.mcp_auth.config import (
    AUTH_CODE_TTL_SECONDS,
    CONSENT_PATH,
    MAX_AUTH_CODE_BYTES,
    MAX_CONSENT_FORM_BYTES,
    STATE_TTL_SECONDS,
)
from altissimo.mcp_auth.crypto import client_id_digest
from altissimo.mcp_auth.identity import generate_pkce_pair
from altissimo.mcp_auth.pages import render_consent_page, render_error_page, security_headers
from altissimo.mcp_auth.policies import AccessPolicy, AllOf, AllowEmails, AnyOf
from altissimo.mcp_auth.types import IdentityAccessDeniedError, TokenSizeError

if TYPE_CHECKING:
    from collections.abc import Mapping

    from starlette.requests import Request as StarletteRequest

    from altissimo.mcp_auth.server import MCPAuth

logger = logging.getLogger("altissimo.mcp_auth")

_ANY_URL_ADAPTER: TypeAdapter[AnyUrl] = TypeAdapter(AnyUrl)


def _policy_logs_unpinned_subject(policy: AccessPolicy) -> bool:
    if isinstance(policy, AllowEmails):
        return policy.should_log_unpinned_subject
    if isinstance(policy, (AllOf, AnyOf)):
        return any(_policy_logs_unpinned_subject(child) for child in policy.policies)
    return False


def _clear_cookie(auth: MCPAuth, response: Response, name: str) -> None:
    response.delete_cookie(
        key=name,
        path="/",
        secure=auth.is_https,
        httponly=True,
        samesite="lax",
    )


def _error_page(auth: MCPAuth, *, title: str, message: str, status_code: int = 400) -> Response:
    return render_error_page(
        server_name=auth.server_name,
        title=title,
        message=message,
        support_text=auth.error_page_support_text,
        status_code=status_code,
    )


def _is_state_redirect_allowed(auth: MCPAuth, *, redirect_uri: str, client_id: str) -> bool:
    static_client = auth._static_clients_by_id.get(client_id)
    if static_client is not None:
        try:
            StaticClientInformation.from_static_client(static_client).validate_redirect_uri(
                _ANY_URL_ADAPTER.validate_python(redirect_uri)
            )
        except Exception:
            return False
        return True
    return auth.redirect_policy.is_allowed(redirect_uri)


def _validate_consent_state(auth: MCPAuth, raw_state: str | None) -> dict[str, Any] | Response:
    if not raw_state:
        return _error_page(
            auth,
            title="Sign-in session missing",
            message=(
                "The authorization request is missing its state parameter. "
                "Please start sign-in again from your MCP client."
            ),
            status_code=400,
        )
    decoded = auth.keyring.decode_jwt(
        raw_state,
        purpose="consent",
        issuer=auth.base_url,
        require_exp=True,
    )
    if decoded is None:
        return _error_page(
            auth,
            title="Sign-in session expired",
            message=(
                "This authorization request is invalid or has expired. Please start sign-in again from your MCP client."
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
        or not _is_state_redirect_allowed(auth, redirect_uri=redirect_uri, client_id=client_id)
    ):
        return _error_page(
            auth,
            title="Disallowed redirect URI",
            message="The callback URL in this authorization request is not permitted by this server.",
            status_code=400,
        )
    return claims


async def _begin_upstream_signin(
    auth: MCPAuth,
    claims: Mapping[str, Any],
    *,
    clear_consent_cookie: bool = False,
) -> RedirectResponse:
    redirect_uri = str(claims["redirect_uri"])
    signin_nonce = secrets.token_urlsafe(32)
    upstream_verifier, upstream_challenge = generate_pkce_pair()
    upstream_nonce = secrets.token_urlsafe(24)

    state_jwt = auth.keyring.encode_jwt(
        {
            "browser_binding": auth.keyring.hash_binding("browser_binding", signin_nonce),
            "upstream_pkce_verifier": upstream_verifier,
            "upstream_nonce": upstream_nonce,
            "client_id": claims["client_id"],
            "redirect_uri": redirect_uri,
            "redirect_uri_provided_explicitly": bool(claims.get("redirect_uri_provided_explicitly", True)),
            "code_challenge": claims["code_challenge"],
            "client_state": claims.get("client_state"),
            "scopes": list(claims.get("scopes") or []),
            "resource": claims.get("resource") or auth.resource_server_url,
        },
        purpose="signin_state",
        issuer=auth.base_url,
        ttl_seconds=STATE_TTL_SECONDS,
    )
    upstream_url_or_coro = auth.identity_provider.build_authorize_url(
        state=state_jwt,
        redirect_uri=auth.upstream_redirect_uri,
        code_challenge=upstream_challenge,
        nonce=upstream_nonce,
    )
    upstream_url = await upstream_url_or_coro if inspect.isawaitable(upstream_url_or_coro) else upstream_url_or_coro
    resp = RedirectResponse(url=upstream_url, status_code=302, headers=security_headers())
    if clear_consent_cookie:
        _clear_cookie(auth, resp, auth.consent_cookie_name)
    resp.set_cookie(
        key=auth.signin_cookie_name,
        value=signin_nonce,
        max_age=STATE_TTL_SECONDS,
        path="/",
        secure=auth.is_https,
        httponly=True,
        samesite="lax",
    )
    return resp


async def handle_start(auth: MCPAuth, request: StarletteRequest) -> Response:
    """Bind the browser cookie and redirect straight to the upstream IdP when consent is skipped."""
    validated = _validate_consent_state(auth, request.query_params.get("state"))
    if isinstance(validated, Response):
        return validated
    client_type = str(validated.get("client_type") or "dcr")
    allowed_skip = (
        auth.consent_screen == "never" and (client_type == "static" or auth._allow_unconsented_dynamic_clients)
    ) or (auth.consent_screen == "auto" and client_type == "static")
    if not allowed_skip:
        return _error_page(
            auth,
            title="Consent required",
            message="Please approve client access on the consent page before continuing.",
            status_code=400,
        )
    return await _begin_upstream_signin(auth, validated, clear_consent_cookie=False)


async def handle_consent(auth: MCPAuth, request: StarletteRequest) -> Response:
    """Render or process the per-client consent page."""
    method = request.method.upper()
    if method == "GET":
        return await handle_consent_get(auth, request)
    if method == "POST":
        return await handle_consent_post(auth, request)
    return _error_page(
        auth,
        title="Method not allowed",
        message="Only GET and POST are supported on the consent page.",
        status_code=405,
    )


async def handle_consent_get(auth: MCPAuth, request: StarletteRequest) -> Response:
    """Render the zero-JS per-client consent page and set the SameSite=Lax HttpOnly CSRF cookie."""
    raw_state = request.query_params.get("state")
    validated = _validate_consent_state(auth, raw_state)
    if isinstance(validated, Response):
        return validated

    csrf_token = secrets.token_urlsafe(32)
    csrf_hash = auth.keyring.hash_binding("csrf", csrf_token)
    raw_name = validated.get("client_name")
    raw_cimd_host = validated.get("cimd_host")
    response = render_consent_page(
        server_name=auth.server_name,
        client_type=str(validated.get("client_type") or "dcr"),
        client_name=raw_name if isinstance(raw_name, str) else None,
        cimd_host=raw_cimd_host if isinstance(raw_cimd_host, str) else None,
        redirect_uri=str(validated["redirect_uri"]),
        raw_state=raw_state or "",
        csrf_hash=csrf_hash,
        consent_path=CONSENT_PATH,
    )
    response.set_cookie(
        key=auth.consent_cookie_name,
        value=csrf_token,
        max_age=STATE_TTL_SECONDS,
        path="/",
        secure=auth.is_https,
        httponly=True,
        samesite="lax",
    )
    return response


async def handle_consent_post(auth: MCPAuth, request: StarletteRequest) -> Response:
    """Verify CSRF cookie and signed consent state, then redirect upstream or return ``access_denied``."""
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        return _error_page(
            auth,
            title="Invalid request",
            message="Expected a standard form submission. Please start sign-in again from your MCP client.",
            status_code=400,
        )
    raw_body = await request.body()
    if len(raw_body) > MAX_CONSENT_FORM_BYTES:
        return _error_page(
            auth,
            title="Request too large",
            message="The consent submission exceeded the maximum allowed size.",
            status_code=413,
        )
    try:
        parsed_form = parse_qs(raw_body.decode("utf-8"), keep_blank_values=True)
    except UnicodeDecodeError:
        return _error_page(
            auth,
            title="Invalid request",
            message="The consent submission could not be decoded. Please start sign-in again.",
            status_code=400,
        )

    raw_state = (parsed_form.get("state") or [""])[0]
    form_csrf_hash = (parsed_form.get("csrf_hash") or [""])[0]
    decision = (parsed_form.get("decision") or [""])[0].strip().lower()

    validated = _validate_consent_state(auth, raw_state)
    if isinstance(validated, Response):
        return validated

    cookie_token = request.cookies.get(auth.consent_cookie_name, "")
    if not auth.keyring.verify_binding("csrf", cookie_token, form_csrf_hash):
        logger.warning("Consent submission rejected due to missing or mismatched CSRF cookie")
        return _error_page(
            auth,
            title="Session cookie missing",
            message=(
                "Your browser did not send the consent session cookie. "
                "Please make sure cookies are enabled and start sign-in again in the same browser."
            ),
            status_code=403,
        )

    redirect_uri = str(validated["redirect_uri"])
    client_state = validated.get("client_state")
    redirect_host = urlparse(redirect_uri).netloc or urlparse(redirect_uri).hostname or ""

    if decision == "deny":
        logger.info("Client consent denied for redirect_host=%s", redirect_host)
        await auth._emit_event(
            "consent_denied",
            provider=auth._provider_slug,
            client_id=str(validated["client_id"]),
            redirect_host=redirect_host,
        )
        target = construct_redirect_uri(
            redirect_uri,
            error="access_denied",
            error_description="User denied client authorization",
            state=client_state if isinstance(client_state, str) else None,
            iss=auth.base_url,
        )
        deny_resp = RedirectResponse(url=target, status_code=302, headers=security_headers())
        _clear_cookie(auth, deny_resp, auth.consent_cookie_name)
        return deny_resp

    if decision != "approve":
        return _error_page(
            auth,
            title="Invalid consent decision",
            message="Choose Approve or Deny to continue.",
            status_code=400,
        )

    logger.info(
        "Client consent approved for redirect_host=%s; redirecting to %s",
        redirect_host,
        auth._provider_slug,
    )
    return await _begin_upstream_signin(auth, validated, clear_consent_cookie=True)


async def handle_callback(auth: MCPAuth, request: StarletteRequest) -> Response:
    """Complete upstream sign-in, evaluate ``AccessPolicy``, and redirect an encrypted authorization code."""
    raw_state = request.query_params.get("state")
    if not raw_state:
        return _error_page(
            auth,
            title="Sign-in session missing",
            message=(
                "The sign-in callback is missing its state parameter. Please start sign-in again from your MCP client."
            ),
            status_code=400,
        )

    decoded = auth.keyring.decode_jwt(
        raw_state,
        purpose="signin_state",
        issuer=auth.base_url,
        require_exp=True,
    )
    if decoded is None:
        return _error_page(
            auth,
            title="Sign-in session expired",
            message=(
                "Your sign-in session is invalid or has expired. Please start sign-in again from your MCP client."
            ),
            status_code=400,
        )
    state_claims, _ = decoded

    expected_binding = state_claims.get("browser_binding")
    signin_nonce = request.cookies.get(auth.signin_cookie_name, "")
    if not isinstance(expected_binding, str) or not auth.keyring.verify_binding(
        "browser_binding", signin_nonce, expected_binding
    ):
        logger.warning("Upstream callback rejected: sign-in state is not bound to this browser")
        return _error_page(
            auth,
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
        or not _is_state_redirect_allowed(auth, redirect_uri=redirect_uri, client_id=client_id)
    ):
        return _error_page(
            auth,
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
            iss=auth.base_url,
        )
        resp = RedirectResponse(url=target, status_code=302, headers=security_headers())
        _clear_cookie(auth, resp, auth.signin_cookie_name)
        return resp

    upstream_error = request.query_params.get("error")
    upstream_code = request.query_params.get("code")
    if upstream_error or not upstream_code:
        logger.warning("Upstream sign-in did not complete (provider returned error or no code)")
        return _client_error_redirect("access_denied", "Sign-in was cancelled or failed")

    upstream_verifier = state_claims.get("upstream_pkce_verifier")
    upstream_nonce = state_claims.get("upstream_nonce")
    try:
        identity = await auth.identity_provider.exchange_code(
            code=upstream_code,
            redirect_uri=auth.upstream_redirect_uri,
            code_verifier=upstream_verifier if isinstance(upstream_verifier, str) else None,
            nonce=upstream_nonce if isinstance(upstream_nonce, str) else None,
        )
    except IdentityAccessDeniedError as err:
        logger.warning("Upstream provider denied sign-in: %s", err)
        await auth._emit_event(
            "sign_in_denied",
            provider=auth._provider_slug,
            client_id=client_id,
            reason=str(err),
        )
        return _client_error_redirect("access_denied", str(err))
    except Exception:
        logger.warning("Upstream identity verification failed for provider=%s", auth._provider_slug)
        return _client_error_redirect("server_error", "Failed to verify upstream identity")

    try:
        decision = await auth._evaluate_policy("sign_in", identity)
    except Exception:
        logger.warning(
            "AccessPolicy sign-in check failed for email_hash=%s",
            auth.email_log_id(identity.email),
        )
        return _client_error_redirect("server_error", "Authorization service temporarily unavailable")

    email_hash = auth.email_log_id(identity.email)
    if not decision.allowed:
        logger.warning("Sign-in denied for email_hash=%s", email_hash)
        await auth._emit_event(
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
    effective_scopes = auth._compute_effective_scopes(requested_scopes, decision)
    if any(req not in effective_scopes for req in auth.required_scopes):
        logger.warning("Sign-in denied: required scopes missing for email_hash=%s", email_hash)
        await auth._emit_event(
            "sign_in_denied",
            provider=identity.provider,
            client_id=client_id,
            email_hash=email_hash,
            subject=identity.subject,
            reason="Required scope not granted",
        )
        return _client_error_redirect("access_denied", "Required scope was not granted for this account")

    if _policy_logs_unpinned_subject(auth.policy):
        logger.info("Sign-in approved for email_hash=%s subject=%s", email_hash, identity.subject)
    else:
        logger.info("Sign-in approved for email_hash=%s", email_hash)

    await auth._emit_event(
        "sign_in_allowed",
        provider=identity.provider,
        client_id=client_id,
        email_hash=email_hash,
        subject=identity.subject,
    )

    code_payload: dict[str, Any] = {
        "cid_sha256": client_id_digest(client_id),
        "provider": identity.provider,
        "sub": identity.subject,
        "email": identity.email,
        "email_verified": identity.email_verified,
        "name": identity.name,
        "domain": identity.domain,
        "auth_time": int(auth._clock()),
        "code_challenge": state_claims["code_challenge"],
        "redirect_uri": redirect_uri,
        "redirect_uri_provided_explicitly": bool(state_claims.get("redirect_uri_provided_explicitly", True)),
        "scopes": effective_scopes,
        "resource": state_claims.get("resource") or auth.resource_server_url,
    }
    if decision.extra_claims:
        code_payload["extra_claims"] = dict(decision.extra_claims)

    try:
        sealed_code = auth.keyring.seal_token(
            code_payload,
            purpose="code",
            issuer=auth.base_url,
            ttl_seconds=AUTH_CODE_TTL_SECONDS,
            max_bytes=MAX_AUTH_CODE_BYTES,
        )
    except TokenSizeError:
        logger.warning(
            "Refused oversized authorization code (>%d bytes) for email_hash=%s",
            MAX_AUTH_CODE_BYTES,
            email_hash,
        )
        return _client_error_redirect(
            "server_error",
            "Authorization code exceeds maximum size; keep PolicyDecision.extra_claims small",
        )

    target = construct_redirect_uri(
        redirect_uri,
        code=sealed_code,
        state=client_state if isinstance(client_state, str) else None,
        iss=auth.base_url,
    )
    ok_resp = RedirectResponse(url=target, status_code=302, headers=security_headers())
    _clear_cookie(auth, ok_resp, auth.signin_cookie_name)
    return ok_resp
