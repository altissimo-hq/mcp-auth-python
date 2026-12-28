"""Targeted edge-case and error-path tests across CIMD, Google, OIDC, stores, HTTP, and consent."""

from __future__ import annotations

import html as html_lib
import json
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from mcp.server.mcpserver import MCPServer
from mcp.shared.auth import InvalidRedirectUriError
from pydantic import AnyUrl, TypeAdapter
from starlette.testclient import TestClient

from altissimo.mcp_auth import (
    AllowAll,
    AllowDomains,
    AllowEmails,
    AuthEvent,
    CallablePolicy,
    FirestoreRefreshTokenStore,
    GoogleIdentityProvider,
    Identity,
    IdentityVerificationError,
    InMemoryRefreshTokenStore,
    MCPAuth,
    OIDCIdentityProvider,
    PolicyDecision,
    PolicyUnavailableError,
    RefreshTokenStoreError,
    StaticClient,
)
from altissimo.mcp_auth.cimd import (
    CIMDClientInformation,
    CIMDMetadataFetcher,
    StaticClientInformation,
    validate_cimd_allowed_host,
)
from altissimo.mcp_auth.stores import (
    validate_firestore_collection,
    validate_firestore_database,
    validate_firestore_project,
)
from altissimo.mcp_auth.testing import FakeIdentityProvider, OAuthTestClient

KEY = "e" * 48
BASE_URL = "https://mcp.example.com"
_ANY_URL = TypeAdapter(AnyUrl)


def _extract_input(page_html: str, name: str) -> str:
    m = re.search(rf'name="{re.escape(name)}"\s+value="([^"]*)"', page_html)
    assert m is not None
    return html_lib.unescape(m.group(1))


async def test_cimd_allowed_host_validation_and_transport_errors():
    with pytest.raises(ValueError, match="Invalid hostname"):
        validate_cimd_allowed_host("not a host!")
    with pytest.raises(ValueError, match="IP literals"):
        validate_cimd_allowed_host("93.184.216.34")
    assert validate_cimd_allowed_host("Claude.AI") == "claude.ai"

    cid = "https://client.example.com/meta.json"

    def failing_dns(_host: str) -> list[str]:
        raise OSError("dns down")

    assert await CIMDMetadataFetcher(resolver=failing_dns).fetch(cid) is None

    def timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    f_to = CIMDMetadataFetcher(resolver=lambda _h: ["93.184.216.34"], transport=httpx.MockTransport(timeout_handler))
    assert await f_to.fetch(cid) is None

    def neterr_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    f_err = CIMDMetadataFetcher(resolver=lambda _h: ["93.184.216.34"], transport=httpx.MockTransport(neterr_handler))
    assert await f_err.fetch(cid) is None


async def test_cimd_lru_eviction_and_client_info_redirect_validation():
    cid = "https://client.example.com/meta.json"
    now = [100.0]
    calls = [0]

    def cc_handler(req: httpx.Request) -> httpx.Response:
        calls[0] += 1
        full_id = f"https://client.example.com{req.url.path}"
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json", "Cache-Control": "no-store"},
            json={
                "client_id": full_id,
                "client_name": "C",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
            },
        )

    f_lru = CIMDMetadataFetcher(
        resolver=lambda _h: ["93.184.216.34"],
        transport=httpx.MockTransport(cc_handler),
        clock=lambda: now[0],
        max_cache_entries=1,
    )
    assert await f_lru.fetch("https://client.example.com/a.json") is not None
    assert await f_lru.fetch("https://client.example.com/b.json") is not None
    assert await f_lru.fetch("https://client.example.com/a.json") is not None
    assert calls[0] == 3

    cimd_single = CIMDClientInformation.model_validate(
        {
            "client_id": cid,
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
            "token_endpoint_auth_method": "none",
        }
    )
    cimd_single._redirect_allowed_checker = lambda _u: True
    assert str(cimd_single.validate_redirect_uri(None)) == "https://claude.ai/api/mcp/auth_callback"
    cimd_single._redirect_allowed_checker = lambda _u: False
    with pytest.raises(InvalidRedirectUriError):
        cimd_single.validate_redirect_uri(None)

    static_info = StaticClientInformation.model_validate(
        {
            "client_id": "s1",
            "redirect_uris": ["http://localhost/cb"],
            "token_endpoint_auth_method": "none",
        }
    )
    assert str(static_info.validate_redirect_uri(None)) == "http://localhost/cb"
    assert str(static_info.validate_redirect_uri(_ANY_URL.validate_python("http://localhost:9876/cb"))) == (
        "http://localhost:9876/cb"
    )
    with pytest.raises(InvalidRedirectUriError):
        static_info.validate_redirect_uri(_ANY_URL.validate_python("http://127.0.0.1:9876/cb"))


async def test_google_provider_error_paths():
    with pytest.raises(ValueError, match="client_id"):
        GoogleIdentityProvider(client_id=" ", client_secret="sec", verify_id_token=lambda _t, _a: {})
    with pytest.raises(ValueError, match="client_secret"):
        GoogleIdentityProvider(client_id="cid", client_secret="", verify_id_token=lambda _t, _a: {})
    with pytest.raises(ValueError, match="Invalid Google"):
        GoogleIdentityProvider.from_client_secret_json("not-json", verify_id_token=lambda _t, _a: {})
    with pytest.raises(ValueError, match='"web"'):
        GoogleIdentityProvider.from_client_secret_json("{}", verify_id_token=lambda _t, _a: {})
    with pytest.raises(ValueError, match=r"web\.client_id"):
        GoogleIdentityProvider.from_client_secret_json(
            '{"web": {"client_secret": "s"}}', verify_id_token=lambda _t, _a: {}
        )
    with pytest.raises(ValueError, match=r"web\.client_secret"):
        GoogleIdentityProvider.from_client_secret_json('{"web": {"client_id": "i"}}', verify_id_token=lambda _t, _a: {})

    # Network error on token exchange.
    def net_err(_r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline")

    g_err = GoogleIdentityProvider(
        client_id="cid",
        client_secret="csec",
        verify_id_token=lambda _t, _a: {},
        transport=httpx.MockTransport(net_err),
    )
    with pytest.raises(IdentityVerificationError, match="contact Google"):
        await g_err.exchange_code(code="c", redirect_uri="https://mcp.example.com/oauth/google/callback")

    # Missing id_token, wrong iss, missing sub.
    g_no_tok = GoogleIdentityProvider(
        client_id="cid",
        client_secret="csec",
        verify_id_token=lambda _t, _a: {},
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})),
    )
    with pytest.raises(IdentityVerificationError, match="id_token"):
        await g_no_tok.exchange_code(code="c", redirect_uri="https://mcp.example.com/oauth/google/callback")

    g_bad_iss = GoogleIdentityProvider(
        client_id="cid",
        client_secret="csec",
        verify_id_token=lambda _t, _a: {
            "iss": "https://evil.example",
            "sub": "1",
            "email": "a@b.com",
            "email_verified": True,
        },
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"id_token": "tok"})),
    )
    with pytest.raises(IdentityVerificationError, match="issuer"):
        await g_bad_iss.exchange_code(code="c", redirect_uri="https://mcp.example.com/oauth/google/callback")

    g_no_sub = GoogleIdentityProvider(
        client_id="cid",
        client_secret="csec",
        verify_id_token=lambda _t, _a: {
            "iss": "https://accounts.google.com",
            "email": "a@b.com",
            "email_verified": True,
        },
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"id_token": "tok"})),
    )
    with pytest.raises(IdentityVerificationError, match="sub"):
        await g_no_sub.exchange_code(code="c", redirect_uri="https://mcp.example.com/oauth/google/callback")


async def test_oidc_provider_error_paths_and_loopback_issuer():
    # Loopback HTTP issuer is allowed for local testing.
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["use"] = "sig"  # No kid -> single-key fallback.
    issuer = "http://127.0.0.1:9000"
    now = 1_700_000_000
    tok = jwt.encode(
        {"iss": issuer, "sub": "u1", "aud": "c1", "exp": now + 600, "iat": now, "nbf": now - 5, "nonce": "n1"},
        priv,
        algorithm="RS256",
    )

    def local_idp(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if u.endswith("openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "authorization_endpoint": f"{issuer}/auth",
                    "token_endpoint": f"{issuer}/token",
                    "jwks_uri": f"{issuer}/jwks",
                },
            )
        if u.endswith("/jwks"):
            return httpx.Response(200, json={"keys": [jwk]})
        return httpx.Response(200, json={"id_token": tok})

    p = OIDCIdentityProvider(
        issuer_url=issuer,
        client_id="c1",
        transport=httpx.MockTransport(local_idp),
        clock=lambda: float(now),
    )
    ident = await p.exchange_code(code="ok", redirect_uri="http://127.0.0.1:8000/oauth/oidc/callback", nonce="n1")
    assert ident.subject == "u1"
    assert ident.email is None
    assert ident.email_verified is False

    # Discovery issuer mismatch fails.
    p_bad_disc = OIDCIdentityProvider(
        issuer_url="https://idp.example.com",
        client_id="c1",
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200,
                json={
                    "issuer": "https://other.example.com",
                    "authorization_endpoint": "https://idp.example.com/auth",
                    "token_endpoint": "https://idp.example.com/token",
                    "jwks_uri": "https://idp.example.com/jwks",
                },
            )
        ),
    )
    with pytest.raises(IdentityVerificationError, match="issuer mismatch"):
        await p_bad_disc.build_authorize_url(state="s", redirect_uri="https://mcp.example.com/oauth/oidc/callback")

    # Future nbf fails.
    tok_future_nbf = jwt.encode(
        {"iss": issuer, "sub": "u1", "aud": "c1", "exp": now + 600, "iat": now, "nbf": now + 300, "nonce": "n1"},
        priv,
        algorithm="RS256",
    )
    p_nbf = OIDCIdentityProvider(
        issuer_url=issuer,
        client_id="c1",
        transport=httpx.MockTransport(
            lambda req: (
                httpx.Response(200, json={"id_token": tok_future_nbf})
                if str(req.url).endswith("/token")
                else local_idp(req)
            )
        ),
        clock=lambda: float(now),
    )
    with pytest.raises(IdentityVerificationError, match="nbf"):
        await p_nbf.exchange_code(code="ok", redirect_uri="http://127.0.0.1:8000/oauth/oidc/callback", nonce="n1")


async def test_firestore_validation_and_error_branches():
    with pytest.raises(ValueError, match="Invalid firestore_project"):
        validate_firestore_project("../bad")
    with pytest.raises(ValueError, match="Invalid firestore_database"):
        validate_firestore_database("BAD_DB!")
    with pytest.raises(ValueError, match="Invalid firestore_collection"):
        validate_firestore_collection("bad/col")

    # Async token provider returning empty string raises RefreshTokenStoreError.
    async def empty_tok() -> str:
        return ""

    store_empty = FirestoreRefreshTokenStore(
        project_id="proj-1",
        token_provider=empty_tok,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
    )
    with pytest.raises(RefreshTokenStoreError, match="empty token"):
        await store_empty.create_family(family_id="family_empty_0001", client_id="c", jti="j", expires_at=9_999_999_999)

    # beginTransaction 500, malformed doc, revoke 500, and exhausted 409 contention retries.
    def always_409(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith(":beginTransaction"):
            return httpx.Response(200, json={"transaction": "tx-1"})
        if req.method == "GET":
            return httpx.Response(
                200,
                json={
                    "fields": {
                        "client_id": {"stringValue": "c"},
                        "current_jti": {"stringValue": "j1"},
                        "revoked": {"booleanValue": False},
                        "expires_at": {"integerValue": "9999999999"},
                    }
                },
            )
        if req.url.path.endswith(":commit"):
            return httpx.Response(409)
        if req.method == "PATCH":
            return httpx.Response(500)
        return httpx.Response(200, json={})

    store_409 = FirestoreRefreshTokenStore(
        project_id="proj-1",
        token_provider=lambda: "tok",
        transport=httpx.MockTransport(always_409),
        max_tx_retries=2,
    )
    with pytest.raises(RefreshTokenStoreError, match="contention"):
        await store_409.rotate_family(
            family_id="family_409_0001", client_id="c", presented_jti="j1", new_jti="j2", expires_at=9_999_999_999
        )
    with pytest.raises(RefreshTokenStoreError, match="revoke"):
        await store_409.revoke_family(family_id="family_409_0001")


def _make_edge_auth_app(
    *,
    events: list[AuthEvent] | None = None,
    health: dict[str, Any] | None = None,
) -> tuple[FakeIdentityProvider, Any]:
    fake = FakeIdentityProvider()
    auth = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=fake,
        policy=AllowEmails(["owner@example.com"]),
        refresh_store=InMemoryRefreshTokenStore(),
        on_event=events.append if events is not None else None,
        error_page_support_text="Contact support@example.com for help.",
    )
    server = MCPServer(name="edge", **auth.server_kwargs())
    return fake, auth.build_http_app(server, host="0.0.0.0", health=health)


def _start_consent(http: TestClient, *, state: str = "st-edge") -> str:
    reg = http.post(
        "/register",
        json={"redirect_uris": ["https://claude.ai/api/mcp/auth_callback"], "token_endpoint_auth_method": "none"},
    ).json()
    r_auth = http.get(
        "/authorize",
        params={
            "client_id": reg["client_id"],
            "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
            "response_type": "code",
            "code_challenge": "a" * 43,
            "code_challenge_method": "S256",
            "state": state,
        },
        follow_redirects=False,
    )
    return r_auth.headers["location"]


def test_health_middleware_serves_get_and_head_before_host_validation():
    _fake, app = _make_edge_auth_app(health={"ok": True})
    with TestClient(app, base_url=BASE_URL) as http:
        assert http.get("/health", headers={"Host": "probe"}).json() == {"ok": True}
        head = http.head("/health", headers={"Host": "probe"})
        assert head.status_code == 200
        assert head.content == b""


def test_consent_csrf_and_form_validation_errors():
    _fake, app = _make_edge_auth_app()
    with TestClient(app, base_url=BASE_URL) as http:
        consent_loc = _start_consent(http)
        start_state = parse_qs(urlparse(consent_loc).query)["state"][0]

        r_start_blocked = http.get("/oauth/start", params={"state": start_state})
        assert r_start_blocked.status_code == 400
        assert "Consent required" in r_start_blocked.text
        assert "Contact support@example.com" in r_start_blocked.text

        page = http.get(consent_loc)
        state_val = _extract_input(page.text, "state")
        csrf_val = _extract_input(page.text, "csrf_hash")

        assert http.post("/oauth/consent", json={"state": state_val}).status_code == 400
        assert (
            http.post(
                "/oauth/consent", data={"state": state_val, "csrf_hash": csrf_val, "decision": "maybe"}
            ).status_code
            == 400
        )

        http.cookies.clear()
        r_csrf = http.post(
            "/oauth/consent",
            data={"state": state_val, "csrf_hash": csrf_val, "decision": "approve"},
        )
        assert r_csrf.status_code == 403
        assert "text/html" in r_csrf.headers["content-type"]


def test_consent_deny_redirects_access_denied_with_iss():
    events: list[AuthEvent] = []
    _fake, app = _make_edge_auth_app(events=events)
    with TestClient(app, base_url=BASE_URL) as http:
        consent_loc = _start_consent(http, state="st-deny")
        page = http.get(consent_loc)
        state_val = _extract_input(page.text, "state")
        csrf_val = _extract_input(page.text, "csrf_hash")

        r_deny = http.post(
            "/oauth/consent",
            data={"state": state_val, "csrf_hash": csrf_val, "decision": "deny"},
            follow_redirects=False,
        )
        assert r_deny.status_code == 302
        deny_qs = parse_qs(urlparse(r_deny.headers["location"]).query)
        assert deny_qs["error"] == ["access_denied"]
        assert deny_qs["state"] == ["st-deny"]
        assert deny_qs["iss"] == [BASE_URL]
        assert any(e.type == "consent_denied" for e in events)


def test_callback_error_paths_and_malformed_basic_auth():
    fake, app = _make_edge_auth_app()
    with TestClient(app, base_url=BASE_URL) as http:
        consent_loc = _start_consent(http)

        page1 = http.get(consent_loc)
        r_app1 = http.post(
            "/oauth/consent",
            data={
                "state": _extract_input(page1.text, "state"),
                "csrf_hash": _extract_input(page1.text, "csrf_hash"),
                "decision": "approve",
            },
            follow_redirects=False,
        )
        up_state1 = parse_qs(urlparse(r_app1.headers["location"]).query)["state"][0]
        r_cancel = http.get(
            "/oauth/fake/callback", params={"error": "access_denied", "state": up_state1}, follow_redirects=False
        )
        assert r_cancel.status_code == 302
        cancel_qs = parse_qs(urlparse(r_cancel.headers["location"]).query)
        assert cancel_qs["error"] == ["access_denied"]
        assert cancel_qs["iss"] == [BASE_URL]

        fake.error = IdentityVerificationError("upstream failed")
        page2 = http.get(consent_loc)
        r_app2 = http.post(
            "/oauth/consent",
            data={
                "state": _extract_input(page2.text, "state"),
                "csrf_hash": _extract_input(page2.text, "csrf_hash"),
                "decision": "approve",
            },
            follow_redirects=False,
        )
        up_state2 = parse_qs(urlparse(r_app2.headers["location"]).query)["state"][0]
        r_fail = http.get("/oauth/fake/callback", params={"code": "c", "state": up_state2}, follow_redirects=False)
        assert r_fail.status_code == 302
        fail_qs = parse_qs(urlparse(r_fail.headers["location"]).query)
        assert fail_qs["error"] == ["server_error"]
        assert fail_qs["iss"] == [BASE_URL]

        assert http.get("/oauth/fake/callback").status_code == 400
        assert http.get("/oauth/fake/callback", params={"state": "invalid"}).status_code == 400

        r_bad_basic = http.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": "x"},
            headers={"Authorization": "Basic !!!not-base64!!!"},
        )
        assert r_bad_basic.status_code == 401


def test_from_env_invalid_values_and_policy_sign_in_outage():
    base = {
        "MCP_BASE_URL": "http://127.0.0.1:8000",
        "MCP_SIGNING_KEY": KEY,
        "MCP_GOOGLE_CLIENT_ID": "id",
        "MCP_GOOGLE_CLIENT_SECRET": "sec",
        "MCP_ALLOWED_EMAILS": "a@example.com",
    }
    with pytest.raises(ValueError, match="boolean"):
        MCPAuth.from_env(env={**base, "MCP_CIMD": "notabool"})
    with pytest.raises(ValueError, match="integer"):
        MCPAuth.from_env(env={**base, "MCP_ACCESS_TOKEN_TTL": "abc"})
    with pytest.raises(ValueError, match="between"):
        MCPAuth.from_env(env={**base, "MCP_ACCESS_TOKEN_TTL": "10"})
    with pytest.raises(ValueError, match="CONSENT_SCREEN"):
        MCPAuth.from_env(env={**base, "MCP_CONSENT_SCREEN": "sometimes"})
    with pytest.raises(ValueError, match="IDENTITY_PROVIDER"):
        MCPAuth.from_env(env={**base, "MCP_IDENTITY_PROVIDER": "unknown"})
    with pytest.raises(ValueError, match="REFRESH_STORE"):
        MCPAuth.from_env(env={**base, "MCP_REFRESH_STORE": "redis"})
    with pytest.raises(ValueError, match="FIRESTORE_PROJECT"):
        MCPAuth.from_env(env={**base, "MCP_REFRESH_STORE": "firestore"})

    # PolicyUnavailableError on sign-in redirects with server_error + iss.
    def boom(_i: Identity) -> PolicyDecision:
        raise PolicyUnavailableError("outage")

    auth = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=FakeIdentityProvider(),
        policy=CallablePolicy(boom),
        refresh_store=InMemoryRefreshTokenStore(),
    )
    server = MCPServer(name="boom", **auth.server_kwargs())
    app = auth.build_http_app(server, host="0.0.0.0")
    with OAuthTestClient(app, base_url=BASE_URL) as client, pytest.raises(AssertionError, match="server_error"):
        client.authenticate()

    # AllowDomains / AllowEmails constructor validation.
    with pytest.raises(ValueError, match="at least one email"):
        AllowEmails([])
    with pytest.raises(ValueError, match="at least one domain"):
        AllowDomains([])
    with pytest.raises(ValueError, match="client_secret"):
        StaticClient(
            client_id="c",
            redirect_uris=["https://claude.ai/api/mcp/auth_callback"],
            token_endpoint_auth_method="client_secret_post",
            client_secret=None,
        )
    with pytest.raises(ValueError, match="client_secret"):
        StaticClient(
            client_id="c",
            redirect_uris=["https://claude.ai/api/mcp/auth_callback"],
            token_endpoint_auth_method="none",
            client_secret="nope",
        )


async def test_firestore_additional_error_responses_and_oidc_http_errors():
    # Firestore beginTransaction HTTP 500, missing tx id, GET 500, malformed fields, commit 500.
    for handler in [
        lambda _r: httpx.Response(500),
        lambda r: httpx.Response(200, json={}) if r.url.path.endswith(":beginTransaction") else httpx.Response(200),
        lambda r: (
            httpx.Response(200, json={"transaction": "t"})
            if r.url.path.endswith(":beginTransaction")
            else httpx.Response(500)
            if r.method == "GET"
            else httpx.Response(200, json={})
        ),
        lambda r: (
            httpx.Response(200, json={"transaction": "t"})
            if r.url.path.endswith(":beginTransaction")
            else httpx.Response(200, json={"fields": {"client_id": {"stringValue": "c"}}})
            if r.method == "GET"
            else httpx.Response(200, json={})
        ),
        lambda r: (
            httpx.Response(200, json={"transaction": "t"})
            if r.url.path.endswith(":beginTransaction")
            else httpx.Response(
                200,
                json={
                    "fields": {
                        "client_id": {"stringValue": "c"},
                        "current_jti": {"stringValue": "j1"},
                        "revoked": {"booleanValue": False},
                        "expires_at": {"integerValue": "9999999999"},
                    }
                },
            )
            if r.method == "GET"
            else httpx.Response(500)
        ),
    ]:
        st = FirestoreRefreshTokenStore(
            project_id="proj-1",
            token_provider=lambda: "tok",
            transport=httpx.MockTransport(handler),
        )
        with pytest.raises(RefreshTokenStoreError):
            await st.rotate_family(
                family_id="family_err_0001", client_id="c", presented_jti="j1", new_jti="j2", expires_at=9_999_999_999
            )

    # OIDC discovery HTTP 500, oversized discovery, invalid JSON, missing endpoints.
    for resp in [
        httpx.Response(500),
        httpx.Response(200, content=b"x" * (260 * 1024)),
        httpx.Response(200, text="not-json"),
        httpx.Response(200, json={"issuer": "https://idp.example.com"}),
    ]:
        p = OIDCIdentityProvider(
            issuer_url="https://idp.example.com",
            client_id="c1",
            transport=httpx.MockTransport(lambda _r, response=resp: response),
        )
        with pytest.raises(IdentityVerificationError):
            await p.build_authorize_url(state="s", redirect_uri="https://mcp.example.com/oauth/oidc/callback")


def test_async_on_event_and_callback_exception_resilience():
    seen: list[str] = []

    async def flaky_event_listener(event: AuthEvent) -> None:
        seen.append(event.type)
        if event.type == "sign_in_allowed":
            raise RuntimeError("listener bug should not break sign-in")

    auth = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=FakeIdentityProvider(),
        policy=AllowAll(),
        refresh_store=InMemoryRefreshTokenStore(),
        consent_screen="never",
        allow_unconsented_dynamic_clients=True,
        on_event=flaky_event_listener,
    )
    server = MCPServer(name="ev", **auth.server_kwargs())
    app = auth.build_http_app(server, host="0.0.0.0")
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        client.authenticate()
    assert "sign_in_allowed" in seen
