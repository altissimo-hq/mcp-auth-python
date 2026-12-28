"""Public testing helpers and protocol contract suites for ``altissimo.mcp_auth`` consumers."""

from __future__ import annotations

import base64
import hashlib
import html as html_lib
import re
import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

import anyio
from starlette.testclient import TestClient

from altissimo.mcp_auth.types import (
    FamilyAlreadyExistsError,
    Identity,
    IdentityVerificationError,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from altissimo.mcp_auth.identity import IdentityProvider
    from altissimo.mcp_auth.server import MCPAuth
    from altissimo.mcp_auth.stores import RefreshTokenStore

__all__ = [
    "FakeIdentityProvider",
    "OAuthTestClient",
    "RecordedAuthCall",
    "RecordedExchangeCall",
    "assert_identity_provider_contract",
    "assert_refresh_store_contract",
]


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


@dataclass
class RecordedAuthCall:
    """Recorded upstream authorize URL request."""

    state: str
    redirect_uri: str
    code_challenge: str | None
    nonce: str | None


@dataclass
class RecordedExchangeCall:
    """Recorded upstream authorization code exchange request."""

    code: str
    redirect_uri: str
    code_verifier: str | None
    nonce: str | None


class FakeIdentityProvider:
    """In-memory ``IdentityProvider`` for fast, monkeypatch-free OAuth 2.1 integration tests.

    Args:
        identity: Default ``Identity`` returned by ``exchange_code``.
        identities_by_code: Optional mapping of authorization code -> ``Identity``.
        error: Optional exception to raise from ``exchange_code``.
        name: Provider slug (defaults to ``"fake"``).
    """

    def __init__(
        self,
        identity: Identity | None = None,
        *,
        identities_by_code: Mapping[str, Identity] | None = None,
        error: Exception | None = None,
        name: str = "fake",
    ) -> None:
        self._name = name
        self.identity = identity or Identity(
            provider=name,
            subject="user-123",
            email="owner@example.com",
            email_verified=True,
            name="Test Owner",
        )
        self.identities_by_code: dict[str, Identity] = dict(identities_by_code or {})
        self.error = error
        self.authorize_calls: list[RecordedAuthCall] = []
        self.exchange_calls: list[RecordedExchangeCall] = []

    @property
    def name(self) -> str:
        return self._name

    async def build_authorize_url(
        self,
        *,
        state: str,
        redirect_uri: str,
        code_challenge: str | None = None,
        nonce: str | None = None,
    ) -> str:
        self.authorize_calls.append(
            RecordedAuthCall(
                state=state,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                nonce=nonce,
            )
        )
        return f"https://fake-idp.example/authorize?state={state}"

    async def exchange_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
        nonce: str | None = None,
    ) -> Identity:
        self.exchange_calls.append(
            RecordedExchangeCall(
                code=code,
                redirect_uri=redirect_uri,
                code_verifier=code_verifier,
                nonce=nonce,
            )
        )
        if self.error is not None:
            raise self.error
        if code in self.identities_by_code:
            return self.identities_by_code[code]
        return self.identity


def _make_pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _extract_input_value(page_html: str, name: str) -> str:
    match = re.search(rf'name="{re.escape(name)}"\s+value="([^"]*)"', page_html)
    if match is None:
        raise AssertionError(f"Could not find hidden form field {name!r} on consent page")
    return html_lib.unescape(match.group(1))


class OAuthTestClient:
    """High-level test driver for an ASGI app secured with ``MCPAuth``.

    Use as a context manager so ASGI lifespan starts and shuts down cleanly:

    ```python
    with OAuthTestClient(app, base_url="https://mcp.example.com") as client:
        tokens = client.authenticate()
        result = client.call_tool("hello_world")
    ```
    """

    def __init__(
        self,
        app: Any,
        *,
        auth: MCPAuth | None = None,
        base_url: str | None = None,
        mcp_path: str | None = None,
        provider_name: str | None = None,
    ) -> None:
        self.app = app
        resolved_base = (
            base_url if base_url is not None else (auth.base_url if auth is not None else "https://mcp.example.com")
        )
        resolved_path = mcp_path if mcp_path is not None else (auth.mcp_path if auth is not None else "/mcp")
        resolved_provider = (
            provider_name
            if provider_name is not None
            else (auth.identity_provider.name if auth is not None else "fake")
        )
        self.base_url = resolved_base.rstrip("/")
        self.mcp_path = resolved_path
        self.provider_name = resolved_provider
        self._tc: TestClient | None = None
        self.client_id: str | None = None
        self.client_secret: str | None = None
        self.access_token: str | None = None
        self.refresh_token: str | None = None
        self.session_id: str | None = None

    @property
    def http(self) -> TestClient:
        if self._tc is None:
            raise RuntimeError("Use OAuthTestClient as a context manager: 'with OAuthTestClient(...) as client:'")
        return self._tc

    def __enter__(self) -> OAuthTestClient:
        self._tc = TestClient(self.app, base_url=self.base_url)
        self._tc.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._tc is not None:
            self._tc.__exit__(exc_type, exc, tb)
            self._tc = None

    def register(
        self,
        *,
        redirect_uris: Sequence[str] = ("https://claude.ai/api/mcp/auth_callback",),
        client_name: str = "Test Client",
        token_endpoint_auth_method: str = "none",
        scope: str | None = None,
        grant_types: Sequence[str] = ("authorization_code", "refresh_token"),
        response_types: Sequence[str] = ("code",),
    ) -> dict[str, Any]:
        """Dynamically register an OAuth client via ``POST /register``."""
        body: dict[str, Any] = {
            "client_name": client_name,
            "redirect_uris": list(redirect_uris),
            "token_endpoint_auth_method": token_endpoint_auth_method,
            "grant_types": list(grant_types),
            "response_types": list(response_types),
        }
        if scope is not None:
            body["scope"] = scope
        resp = self.http.post("/register", json=body)
        _require(resp.status_code == 201, f"DCR failed ({resp.status_code}): {resp.text}")
        data: dict[str, Any] = resp.json()
        self.client_id = data["client_id"]
        self.client_secret = data.get("client_secret")
        return data

    def authenticate(
        self,
        *,
        client_id: str | None = None,
        client_secret: str | None = None,
        redirect_uri: str = "https://claude.ai/api/mcp/auth_callback",
        token_endpoint_auth_method: str = "none",
        scope: str | None = None,
        resource: str | None = None,
        upstream_code: str = "test-upstream-code",
        client_state: str = "client-state-123",
        provider_name: str | None = None,
    ) -> dict[str, Any]:
        """Run DCR (if ``client_id`` not given) + ``/authorize`` + consent + callback + ``/token``."""
        if client_id is None:
            reg = self.register(
                redirect_uris=[redirect_uri],
                token_endpoint_auth_method=token_endpoint_auth_method,
                scope=scope,
            )
            client_id = reg["client_id"]
            client_secret = reg.get("client_secret")
        else:
            self.client_id = client_id
            self.client_secret = client_secret

        verifier, challenge = _make_pkce()
        auth_params: dict[str, str] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": client_state,
        }
        if scope is not None:
            auth_params["scope"] = scope
        if resource is not None:
            auth_params["resource"] = resource

        auth_resp = self.http.get("/authorize", params=auth_params, follow_redirects=False)
        _require(auth_resp.status_code == 302, f"/authorize failed ({auth_resp.status_code}): {auth_resp.text}")
        next_loc = auth_resp.headers["location"]
        parsed_next = urlparse(next_loc)

        if parsed_next.path == "/oauth/consent":
            consent_page = self.http.get(next_loc, follow_redirects=False)
            _require(consent_page.status_code == 200, f"GET /oauth/consent failed: {consent_page.text}")
            state_val = _extract_input_value(consent_page.text, "state")
            csrf_val = _extract_input_value(consent_page.text, "csrf_hash")
            approve_resp = self.http.post(
                "/oauth/consent",
                data={"state": state_val, "csrf_hash": csrf_val, "decision": "approve"},
                follow_redirects=False,
            )
            _require(approve_resp.status_code == 302, f"POST /oauth/consent failed: {approve_resp.text}")
            upstream_loc = approve_resp.headers["location"]
        elif parsed_next.path == "/oauth/start":
            start_resp = self.http.get(next_loc, follow_redirects=False)
            _require(start_resp.status_code == 302, f"GET /oauth/start failed: {start_resp.text}")
            upstream_loc = start_resp.headers["location"]
        else:
            raise AssertionError(f"Unexpected /authorize redirect target: {next_loc}")

        upstream_qs = parse_qs(urlparse(upstream_loc).query)
        upstream_state = upstream_qs["state"][0]
        slug = provider_name or self.provider_name
        cb_resp = self.http.get(
            f"/oauth/{slug}/callback",
            params={"code": upstream_code, "state": upstream_state},
            follow_redirects=False,
        )
        _require(cb_resp.status_code == 302, f"Upstream callback failed ({cb_resp.status_code}): {cb_resp.text}")
        cb_loc = cb_resp.headers["location"]
        cb_qs = parse_qs(urlparse(cb_loc).query)
        if "error" in cb_qs:
            raise AssertionError(f"Callback returned OAuth error: {cb_qs}")
        _require(cb_qs.get("state") == [client_state], f"Callback state mismatch: {cb_qs.get('state')}")
        _require(cb_qs.get("iss") == [self.base_url], f"Callback iss mismatch: {cb_qs.get('iss')}")
        auth_code = cb_qs["code"][0]

        token_form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": auth_code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": verifier,
        }
        if client_secret is not None:
            token_form["client_secret"] = client_secret
        token_resp = self.http.post("/token", data=token_form)
        _require(token_resp.status_code == 200, f"/token failed ({token_resp.status_code}): {token_resp.text}")
        tokens: dict[str, Any] = token_resp.json()
        self.access_token = tokens["access_token"]
        self.refresh_token = tokens.get("refresh_token")
        self.session_id = None
        return tokens

    def refresh(
        self,
        *,
        refresh_token: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        scope: str | None = None,
    ) -> dict[str, Any]:
        """Exchange a refresh token at ``POST /token``."""
        rt = refresh_token or self.refresh_token
        cid = client_id or self.client_id
        csec = client_secret if client_secret is not None else self.client_secret
        _require(bool(rt), "Call authenticate() first or pass refresh_token")
        _require(bool(cid), "Call authenticate() first or pass client_id")
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": str(rt),
            "client_id": str(cid),
        }
        if csec is not None:
            form["client_secret"] = csec
        if scope is not None:
            form["scope"] = scope
        resp = self.http.post("/token", data=form)
        _require(resp.status_code == 200, f"Refresh failed ({resp.status_code}): {resp.text}")
        tokens: dict[str, Any] = resp.json()
        self.access_token = tokens["access_token"]
        self.refresh_token = tokens.get("refresh_token")
        return tokens

    def revoke(
        self,
        *,
        token: str | None = None,
        token_type_hint: str = "refresh_token",
        client_id: str | None = None,
        client_secret: str | None = None,
    ) -> int:
        """Revoke a token at ``POST /revoke`` and return the HTTP status code."""
        tok = token or self.refresh_token
        cid = client_id or self.client_id
        csec = client_secret if client_secret is not None else self.client_secret
        _require(bool(tok), "Call authenticate() first or pass token")
        _require(bool(cid), "Call authenticate() first or pass client_id")
        form: dict[str, str] = {
            "token": str(tok),
            "token_type_hint": token_type_hint,
            "client_id": str(cid),
        }
        if csec is not None:
            form["client_secret"] = csec
        resp = self.http.post("/revoke", data=form)
        return resp.status_code

    def initialize(self, *, access_token: str | None = None) -> dict[str, Any]:
        """Run the MCP ``initialize`` + ``notifications/initialized`` handshake and track ``Mcp-Session-Id``."""
        self.session_id = None
        result = self.rpc(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "OAuthTestClient", "version": "0.1.0"},
            },
            access_token=access_token,
        )
        token = access_token or self.access_token
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-11-25",
        }
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if self.session_id is not None:
            headers["Mcp-Session-Id"] = self.session_id
        self.http.post(
            self.mcp_path,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers=headers,
        )
        return result

    def rpc(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        access_token: str | None = None,
        session_id: str | None = None,
        request_id: int = 1,
    ) -> dict[str, Any]:
        """Send a JSON-RPC request to the Streamable HTTP MCP endpoint and return the parsed response."""
        token = access_token or self.access_token
        effective_session = session_id if session_id is not None else self.session_id
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-11-25",
        }
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if effective_session is not None:
            headers["Mcp-Session-Id"] = effective_session
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = dict(params)
        resp = self.http.post(self.mcp_path, json=payload, headers=headers)
        if (
            resp.status_code == 400
            and method != "initialize"
            and effective_session is None
            and "session" in resp.text.lower()
        ):
            self.initialize(access_token=token)
            if self.session_id is not None:
                headers["Mcp-Session-Id"] = self.session_id
            resp = self.http.post(self.mcp_path, json=payload, headers=headers)
        _require(resp.status_code == 200, f"MCP RPC {method!r} failed ({resp.status_code}): {resp.text}")
        returned_session = resp.headers.get("mcp-session-id")
        if returned_session and session_id is None:
            self.session_id = returned_session
        content_type = resp.headers.get("content-type", "")
        if "text/event-stream" in content_type:
            import json

            for line in resp.text.splitlines():
                if line.startswith("data:"):
                    raw_data = line[len("data:") :].strip()
                    if raw_data:
                        parsed: dict[str, Any] = json.loads(raw_data)
                        if parsed.get("id") == request_id:
                            return parsed
            raise AssertionError(f"No JSON-RPC response in SSE stream: {resp.text}")
        return dict(resp.json())

    def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        access_token: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Call an MCP tool via ``tools/call`` and return the JSON-RPC result object."""
        response = self.rpc(
            "tools/call",
            {"name": name, "arguments": dict(arguments or {})},
            access_token=access_token,
            session_id=session_id,
        )
        _require("result" in response, f"Tool call {name!r} returned error: {response}")
        return dict(response["result"])


async def assert_identity_provider_contract(
    provider: IdentityProvider,
    *,
    valid_code: str,
    redirect_uri: str = "https://mcp.example.com/oauth/test/callback",
    code_challenge: str = "test-challenge",
    code_verifier: str = "test-verifier",
    nonce: str = "test-nonce",
    invalid_code: str | None = None,
) -> Identity:
    """Verify that a custom ``IdentityProvider`` conforms to the ``altissimo.mcp_auth`` contract."""
    _require(isinstance(provider.name, str) and bool(provider.name.strip()), "provider.name must be a non-empty string")
    state = "contract-state-123"
    url = await provider.build_authorize_url(
        state=state,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        nonce=nonce,
    )
    parsed = urlparse(url)
    _require(parsed.scheme in ("https", "http"), f"build_authorize_url returned unsupported scheme: {parsed.scheme!r}")
    _require(bool(parsed.netloc), f"build_authorize_url returned URL without host: {url!r}")
    qs = parse_qs(parsed.query)
    _require(qs.get("state") == [state], f"build_authorize_url state mismatch: {qs.get('state')!r}")
    _require(
        qs.get("redirect_uri") == [redirect_uri],
        f"build_authorize_url redirect_uri mismatch: {qs.get('redirect_uri')!r}",
    )

    identity = await provider.exchange_code(
        code=valid_code,
        redirect_uri=redirect_uri,
        code_verifier=code_verifier,
        nonce=nonce,
    )
    _require(isinstance(identity, Identity), f"exchange_code must return Identity, got {type(identity).__name__}")
    _require(
        identity.provider == provider.name,
        f"identity.provider ({identity.provider!r}) must match provider.name ({provider.name!r})",
    )
    _require(
        isinstance(identity.subject, str) and bool(identity.subject.strip()),
        "identity.subject must be a non-empty string",
    )
    _require(isinstance(identity.email_verified, bool), "identity.email_verified must be a bool")
    if identity.email is not None:
        _require(
            identity.email == identity.email.strip().lower(),
            f"identity.email must be stripped lowercase, got {identity.email!r}",
        )

    if invalid_code is not None:
        try:
            await provider.exchange_code(
                code=invalid_code,
                redirect_uri=redirect_uri,
                code_verifier=code_verifier,
                nonce=nonce,
            )
        except IdentityVerificationError:
            pass
        else:
            raise AssertionError("Expected IdentityVerificationError for invalid_code")

    return identity


async def assert_refresh_store_contract(
    store_factory: Callable[[Callable[[], float], int], RefreshTokenStore],
) -> None:
    """Verify that any ``RefreshTokenStore`` implementation satisfies the atomic rotation contract.

    ``store_factory(clock, reuse_grace_seconds)`` must return a fresh ``RefreshTokenStore`` instance
    using ``clock`` for current epoch time and ``reuse_grace_seconds`` for grace-window retries.
    """
    now = [1_700_000_000.0]

    def clock() -> float:
        return now[0]

    grace = 60
    store = store_factory(clock, grace)

    fam = "family_contract_0001"
    await store.create_family(family_id=fam, client_id="client-a", jti="jti-1", expires_at=int(now[0]) + 3600)
    try:
        await store.create_family(family_id=fam, client_id="client-a", jti="jti-x", expires_at=int(now[0]) + 3600)
    except FamilyAlreadyExistsError:
        pass
    else:
        raise AssertionError("create_family must raise FamilyAlreadyExistsError if family_id already exists")

    unknown = await store.rotate_family(
        family_id="family_missing_9999",
        client_id="client-a",
        presented_jti="jti-1",
        new_jti="jti-2",
        expires_at=int(now[0]) + 3600,
    )
    _require(unknown.outcome == "unknown", f"unknown family must return outcome='unknown', got {unknown!r}")

    r1 = await store.rotate_family(
        family_id=fam,
        client_id="client-a",
        presented_jti="jti-1",
        new_jti="jti-2",
        expires_at=int(now[0]) + 3600,
    )
    _require(r1.outcome == "ok" and r1.active_jti == "jti-2", f"rotation failed to advance current_jti: {r1!r}")

    now[0] += 30
    r_grace = await store.rotate_family(
        family_id=fam,
        client_id="client-a",
        presented_jti="jti-1",
        new_jti="jti-should-not-use",
        expires_at=int(now[0]) + 3600,
    )
    _require(
        r_grace.outcome == "ok" and r_grace.active_jti == "jti-2",
        f"grace-window retry must return active_jti='jti-2' without rotating: {r_grace!r}",
    )

    fam_conc = "family_concurrent_0002"
    await store.create_family(family_id=fam_conc, client_id="client-a", jti="c-1", expires_at=int(now[0]) + 3600)
    results: list[Any] = []

    async def _worker(new_jti: str) -> None:
        res = await store.rotate_family(
            family_id=fam_conc,
            client_id="client-a",
            presented_jti="c-1",
            new_jti=new_jti,
            expires_at=int(now[0]) + 3600,
        )
        results.append(res)

    async with anyio.create_task_group() as tg:
        tg.start_soon(_worker, "c-2a")
        tg.start_soon(_worker, "c-2b")
    _require(len(results) == 2, f"expected 2 concurrent rotation results, got {len(results)}")
    _require(all(r.outcome == "ok" for r in results), f"concurrent rotations must succeed via grace: {results!r}")
    _require(
        results[0].active_jti == results[1].active_jti and results[0].active_jti in ("c-2a", "c-2b"),
        f"concurrent rotations must agree on one active_jti: {results!r}",
    )

    now[0] += grace + 10
    r_late = await store.rotate_family(
        family_id=fam,
        client_id="client-a",
        presented_jti="jti-1",
        new_jti="jti-3",
        expires_at=int(now[0]) + 3600,
    )
    _require(r_late.outcome == "reused", f"previous_jti after grace must return 'reused', got {r_late!r}")
    r_after_revoke = await store.rotate_family(
        family_id=fam,
        client_id="client-a",
        presented_jti="jti-2",
        new_jti="jti-4",
        expires_at=int(now[0]) + 3600,
    )
    _require(
        r_after_revoke.outcome == "reused",
        f"current_jti must be rejected after reuse revocation, got {r_after_revoke!r}",
    )

    fam_stale = "family_stale_0003"
    await store.create_family(family_id=fam_stale, client_id="client-a", jti="s-1", expires_at=int(now[0]) + 3600)
    r_stale = await store.rotate_family(
        family_id=fam_stale,
        client_id="client-a",
        presented_jti="s-bogus",
        new_jti="s-2",
        expires_at=int(now[0]) + 3600,
    )
    _require(r_stale.outcome == "reused", f"stale jti must return 'reused', got {r_stale!r}")
    r_stale_follow = await store.rotate_family(
        family_id=fam_stale,
        client_id="client-a",
        presented_jti="s-1",
        new_jti="s-3",
        expires_at=int(now[0]) + 3600,
    )
    _require(
        r_stale_follow.outcome == "reused",
        f"family must stay revoked after stale jti detection, got {r_stale_follow!r}",
    )

    fam_mismatch = "family_mismatch_0004"
    await store.create_family(family_id=fam_mismatch, client_id="client-a", jti="m-1", expires_at=int(now[0]) + 3600)
    r_mis = await store.rotate_family(
        family_id=fam_mismatch,
        client_id="client-evil",
        presented_jti="m-1",
        new_jti="m-2",
        expires_at=int(now[0]) + 3600,
    )
    _require(r_mis.outcome == "reused", f"client_id mismatch must return 'reused', got {r_mis!r}")
    r_mis_follow = await store.rotate_family(
        family_id=fam_mismatch,
        client_id="client-a",
        presented_jti="m-1",
        new_jti="m-3",
        expires_at=int(now[0]) + 3600,
    )
    _require(
        r_mis_follow.outcome == "reused",
        f"family must stay revoked after client_id mismatch, got {r_mis_follow!r}",
    )

    fam_exp = "family_expired_0005"
    await store.create_family(family_id=fam_exp, client_id="client-a", jti="e-1", expires_at=int(now[0]) + 60)
    now[0] += 61
    r_exp = await store.rotate_family(
        family_id=fam_exp,
        client_id="client-a",
        presented_jti="e-1",
        new_jti="e-2",
        expires_at=int(now[0]) + 3600,
    )
    _require(r_exp.outcome == "unknown", f"expired family must return 'unknown', got {r_exp!r}")

    fam_rev = "family_revoke_0006"
    await store.create_family(family_id=fam_rev, client_id="client-a", jti="r-1", expires_at=int(now[0]) + 3600)
    await store.revoke_family(family_id=fam_rev)
    await store.revoke_family(family_id=fam_rev)
    await store.revoke_family(family_id="family_nonexistent_0007")
    r_rev = await store.rotate_family(
        family_id=fam_rev,
        client_id="client-a",
        presented_jti="r-1",
        new_jti="r-2",
        expires_at=int(now[0]) + 3600,
    )
    _require(r_rev.outcome == "reused", f"revoked family must return 'reused', got {r_rev!r}")
