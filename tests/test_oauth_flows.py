"""End-to-end OAuth 2.1 protocol, metadata, consent, scopes, revocation, and security tests."""

from __future__ import annotations

import base64
import logging
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

import httpx
import jwt
import pytest
from mcp.server.mcpserver import MCPServer
from starlette.testclient import TestClient

from altissimo.mcp_auth import (
    DEFAULT_REDIRECT_PRESETS,
    AllowAll,
    AllowEmails,
    AuthEvent,
    CallablePolicy,
    Identity,
    IdentityAccessDeniedError,
    IdentityVerificationError,
    InMemoryRefreshTokenStore,
    MCPAuth,
    PolicyDecision,
    PolicyUnavailableError,
    RefreshTokenStoreError,
    StatelessRefreshTokenStore,
    StaticClient,
    current_identity,
    get_current_identity,
)
from altissimo.mcp_auth.testing import FakeIdentityProvider, OAuthTestClient

KEY = "k" * 48
BASE_URL = "https://mcp.example.com"


def _make_auth_and_app(
    *,
    base_url: str = BASE_URL,
    identity: Identity | None = None,
    policy: Any = None,
    refresh_store: Any = None,
    scopes: list[str] | tuple[str, ...] = (),
    required_scopes: list[str] | tuple[str, ...] | None = None,
    consent_screen: Any = "always",
    allow_unconsented_dynamic_clients: bool = False,
    static_clients: list[StaticClient] | None = None,
    cimd_enabled: bool = True,
    dcr_enabled: bool = True,
    cimd_resolver: Any = None,
    cimd_transport: Any = None,
    redirect_presets: Any = DEFAULT_REDIRECT_PRESETS,
    on_event: Any = None,
    server_name: str = "Test MCP Server",
    max_session_days: int = 90,
    clock: Any = None,
    health: dict[str, Any] | None = None,
    cookie_prefix: str = "mcp_auth",
    json_response: bool = False,
    mcp_path: str = "/mcp",
) -> tuple[MCPAuth, FakeIdentityProvider, Any]:
    if static_clients is None:
        static_clients = []
    fake = FakeIdentityProvider(identity=identity)
    store = refresh_store if refresh_store is not None else InMemoryRefreshTokenStore(clock=clock)
    auth = MCPAuth(
        base_url=base_url,
        signing_keys=KEY,
        identity_provider=fake,
        policy=policy or AllowAll(),
        refresh_store=store,
        scopes=scopes,
        required_scopes=required_scopes,
        consent_screen=consent_screen,
        allow_unconsented_dynamic_clients=allow_unconsented_dynamic_clients,
        static_clients=static_clients,
        cimd_enabled=cimd_enabled,
        dcr_enabled=dcr_enabled,
        cimd_resolver=cimd_resolver,
        cimd_transport=cimd_transport,
        redirect_presets=redirect_presets,
        on_event=on_event,
        server_name=server_name,
        max_session_days=max_session_days,
        clock=clock,
        cookie_prefix=cookie_prefix,
        mcp_path=mcp_path,
    )
    server = MCPServer(name="test", **auth.server_kwargs())

    @server.tool()
    def whoami() -> dict[str, Any]:
        ident = current_identity()
        return {
            "provider": ident.provider,
            "subject": ident.subject,
            "email": ident.email,
            "domain": ident.domain,
            "claims": dict(ident.claims),
        }

    app = auth.build_http_app(server, host="0.0.0.0", health=health, json_response=json_response)
    return auth, fake, app


def test_prm_served_at_root_and_path_inserted_routes():
    """REQ-PROTO-01, REQ-PROTO-08, REQ-DX-01: PRM parity, 401 challenge, no default /health."""
    _auth, _fake, app = _make_auth_and_app(scopes=["myapp.read", "myapp.admin"], required_scopes=["myapp.read"])
    with TestClient(app, base_url=BASE_URL) as http:
        assert http.get("/health").status_code == 404

        prm_path = http.get("/.well-known/oauth-protected-resource/mcp")
        prm_root = http.get("/.well-known/oauth-protected-resource")
        assert prm_path.status_code == 200
        assert prm_root.status_code == 200
        assert prm_path.json() == prm_root.json()
        assert prm_root.json()["resource"] == f"{BASE_URL}/mcp"
        assert prm_root.json()["resource_name"] == "Test MCP Server"
        assert prm_root.json()["authorization_servers"] == [BASE_URL]
        assert prm_root.json()["scopes_supported"] == ["myapp.read", "myapp.admin"]
        for oidc_scope in ("openid", "email", "profile", "offline_access"):
            assert oidc_scope not in prm_root.json()["scopes_supported"]

        opt = http.options("/.well-known/oauth-protected-resource")
        assert opt.status_code == 200
        assert opt.headers.get("access-control-allow-origin") == "*"

        unauth = http.post("/mcp", json={})
        assert unauth.status_code == 401
        www_auth = unauth.headers["www-authenticate"]
        assert f'resource_metadata="{BASE_URL}/.well-known/oauth-protected-resource/mcp"' in www_auth
        assert 'scope="myapp.read myapp.admin"' in www_auth

    assert get_current_identity() is None
    with pytest.raises(LookupError):
        current_identity()


def test_as_metadata_flags_and_no_fake_oidc_configuration():
    """REQ-PROTO-02: RFC 8414 flags, CIMD + RFC 9207 iss, revocation, and no fake OIDC config."""
    auth, _fake, app = _make_auth_and_app(scopes=["myapp.read", "myapp.admin"], required_scopes=["myapp.read"])
    assert auth.revocation_enabled is True
    with TestClient(app, base_url=BASE_URL) as http:
        assert http.get("/.well-known/openid-configuration").status_code == 404
        as_meta = http.get("/.well-known/oauth-authorization-server").json()
        assert as_meta["issuer"] == BASE_URL
        assert not as_meta["issuer"].endswith("/")
        assert as_meta["code_challenge_methods_supported"] == ["S256"]
        assert set(as_meta["token_endpoint_auth_methods_supported"]) >= {
            "none",
            "client_secret_post",
            "client_secret_basic",
        }
        assert as_meta["client_id_metadata_document_supported"] is True
        assert as_meta["authorization_response_iss_parameter_supported"] is True
        assert as_meta["registration_endpoint"] == f"{BASE_URL}/register"
        assert as_meta["revocation_endpoint"] == f"{BASE_URL}/revoke"


def test_403_insufficient_scope_and_policy_scope_intersection():
    """REQ-PROTO-01 & REQ-EXT-05: 403 insufficient_scope challenge + PolicyDecision.scopes intersection."""
    # Server requires 'myapp.admin', policy grants only 'myapp.read' -> denied at sign-in!
    _auth, _fake, app_denied = _make_auth_and_app(
        scopes=["myapp.read", "myapp.admin"],
        required_scopes=["myapp.admin"],
        policy=CallablePolicy(lambda _i: PolicyDecision(allowed=True, scopes=("myapp.read",))),
    )
    with OAuthTestClient(app_denied, base_url=BASE_URL) as client, pytest.raises(AssertionError, match="access_denied"):
        client.authenticate()

    # Mint a valid token with only 'myapp.read' against a server requiring 'myapp.admin' -> 403 insufficient_scope!
    auth, _fake, app = _make_auth_and_app(
        scopes=["myapp.read", "myapp.admin"],
        required_scopes=["myapp.admin"],
    )
    # Directly mint an access token lacking myapp.admin to verify BearerAuth 403 challenge.
    token = auth.keyring.encode_jwt(
        {
            "client_id": "c1",
            "provider": "fake",
            "sub": "u1",
            "email": "owner@example.com",
            "email_verified": True,
            "auth_time": int(time.time()),
            "scopes": ["myapp.read"],
            "resource": f"{BASE_URL}/mcp",
        },
        purpose="access",
        issuer=BASE_URL,
        ttl_seconds=3600,
        audience=f"{BASE_URL}/mcp",
    )
    with TestClient(app, base_url=BASE_URL) as http:
        resp = http.post("/mcp", json={}, headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 403
        www_auth = resp.headers["www-authenticate"]
        assert 'error="insufficient_scope"' in www_auth
        assert 'scope="myapp.read myapp.admin"' in www_auth


@pytest.mark.parametrize(
    "redirect_uri",
    [
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
        "https://chatgpt.com/connector_platform_oauth_redirect",
        "https://chatgpt.com/connector/oauth/abc123",
        "https://antigravity.google/oauth-callback",
        "https://antigravity.google.com/oauth/callback",
        "http://127.0.0.1:43210/callback",
        "http://localhost:43210/callback",
        "http://[::1]:43210/callback",
    ],
)
def test_every_builtin_client_preset_omitted_resource_succeeds(redirect_uri: str):
    """REQ-PROTO-06: Every built-in client preset signs in with omitted resource and calls a tool successfully."""
    _auth, _fake, app = _make_auth_and_app(redirect_presets=DEFAULT_REDIRECT_PRESETS)
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        tokens = client.authenticate(redirect_uri=redirect_uri, resource=None)
        decoded = jwt.decode(tokens["access_token"], options={"verify_signature": False})
        assert decoded["resource"] == f"{BASE_URL}/mcp"
        assert decoded["aud"] == f"{BASE_URL}/mcp"
        res = client.call_tool("whoami")
        assert "user-123" in res["content"][0]["text"]


def test_rfc8707_resource_normalization_and_mismatch_with_rfc9207_iss():
    """REQ-PROTO-06 & REQ-PROTO-09: Normalized resource accepted; mismatch rejected with invalid_target + iss."""
    _auth, _fake, app = _make_auth_and_app()
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        # Uppercase host + explicit :443 + trailing slash normalizes to canonical resource_server_url.
        client.authenticate(resource="HTTPS://MCP.EXAMPLE.COM:443/mcp/")
        assert "user-123" in client.call_tool("whoami")["content"][0]["text"]

        # Mismatched resource redirects with invalid_target AND exact RFC 9207 iss!
        reg = client.register()
        resp = client.http.get(
            "/authorize",
            params={
                "client_id": reg["client_id"],
                "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                "response_type": "code",
                "code_challenge": "a" * 43,
                "code_challenge_method": "S256",
                "state": "st-1",
                "resource": "https://other-server.example.com/mcp",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 302
        qs = parse_qs(urlparse(resp.headers["location"]).query)
        assert qs["error"] == ["invalid_target"]
        assert qs["state"] == ["st-1"]
        assert qs["iss"] == [BASE_URL]


def test_dcr_input_size_caps_and_compact_client_id():
    """REQ-PROTO-04: Body <=16 KB, <=10 redirect_uris, name <=120, URI <=512, compact client_id JWT."""
    _auth, _fake, app = _make_auth_and_app()
    with TestClient(app, base_url=BASE_URL) as http:
        # Oversized body (>16 KB) rejected with 413.
        big_resp = http.post(
            "/register",
            content=b'{"client_name":"'
            + b"x" * (17 * 1024)
            + b'","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}',
            headers={"Content-Type": "application/json"},
        )
        assert big_resp.status_code == 413
        assert big_resp.json()["error"] == "invalid_client_metadata"

        # >10 redirect_uris rejected.
        too_many = http.post(
            "/register",
            json={"redirect_uris": [f"http://127.0.0.1:{8000 + i}/cb" for i in range(11)]},
        )
        assert too_many.status_code == 400
        assert too_many.json()["error"] == "invalid_redirect_uri"

        # client_name > 120 rejected.
        long_name = http.post(
            "/register",
            json={"client_name": "a" * 121, "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]},
        )
        assert long_name.status_code == 400
        assert long_name.json()["error"] == "invalid_client_metadata"

        # redirect_uri > 512 rejected.
        long_uri = http.post(
            "/register",
            json={"redirect_uris": ["http://127.0.0.1:8080/" + "x" * 520]},
        )
        assert long_uri.status_code == 400
        assert long_uri.json()["error"] == "invalid_redirect_uri"

        # Standard registration has compact client_id JWT (<= 2048 bytes) and filters disallowed callbacks.
        ok = http.post(
            "/register",
            json={
                "client_name": "Standard Client",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback", "https://evil.example/cb"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert ok.status_code == 201
        data = ok.json()
        assert data["redirect_uris"] == ["https://claude.ai/api/mcp/auth_callback"]
        assert len(data["client_id"].encode("ascii")) <= 2048


def test_static_clients_priority_over_cimd_and_rotation_semantics():
    """REQ-PROTO-05: Static client beats CIMD even for https:// IDs; public rotates, confidential stays stateless."""
    cimd_calls = [0]

    def fail_if_cimd_fetched(_req: httpx.Request) -> httpx.Response:
        cimd_calls[0] += 1
        return httpx.Response(500)

    static_https_public = StaticClient(
        client_id="https://legacy.partner.example/client",
        redirect_uris=["https://custom-partner.example/oauth/callback"],
        client_name="Legacy Partner",
        token_endpoint_auth_method="none",
    )
    static_conf = StaticClient(
        client_id="claude-static",
        redirect_uris=["https://custom-conf.example/cb"],
        client_name="Static Confidential",
        token_endpoint_auth_method="client_secret_post",
        client_secret="static-secret-xyz",
    )
    _auth, _fake, app = _make_auth_and_app(
        static_clients=[static_https_public, static_conf],
        cimd_resolver=lambda _h: ["93.184.216.34"],
        cimd_transport=httpx.MockTransport(fail_if_cimd_fetched),
    )
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        # Public static client with https:// client_id never fetches CIMD and rotates refresh tokens!
        tok1 = client.authenticate(
            client_id=static_https_public.client_id,
            redirect_uri="https://custom-partner.example/oauth/callback",
        )
        assert cimd_calls[0] == 0
        tok2 = client.refresh()
        assert tok2["refresh_token"] != tok1["refresh_token"]
        # Revoking public static client's refresh token invalidates its family.
        assert client.revoke(token=tok2["refresh_token"]) == 200
        denied = client.http.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tok2["refresh_token"],
                "client_id": static_https_public.client_id,
            },
        )
        assert denied.status_code == 400
        assert denied.json()["error"] == "invalid_grant"

        # Confidential static client stays stateless.
        conf_tok1 = client.authenticate(
            client_id=static_conf.client_id,
            client_secret="static-secret-xyz",
            redirect_uri="https://custom-conf.example/cb",
            token_endpoint_auth_method="client_secret_post",
        )
        conf_tok2 = client.refresh()
        # Re-presenting conf_tok1 still works because confidential clients are stateless!
        conf_tok3 = client.refresh(refresh_token=conf_tok1["refresh_token"])
        assert conf_tok3["access_token"] != conf_tok2["access_token"]


def test_dual_token_auth_methods_and_mismatch_rejection():
    """REQ-PROTO-07: Dual Basic/form secret acceptance and strict mismatch rejection."""
    _auth, _fake, app = _make_auth_and_app()
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        # Register as client_secret_basic, send refresh secret in form body!
        reg_basic = client.register(token_endpoint_auth_method="client_secret_basic")
        cid = reg_basic["client_id"]
        csec = reg_basic["client_secret"]
        tok = client.authenticate(client_id=cid, client_secret=csec, token_endpoint_auth_method="client_secret_basic")
        # Refresh sending secret in form body only (no Basic header).
        r_form = client.http.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tok["refresh_token"],
                "client_id": cid,
                "client_secret": csec,
            },
        )
        assert r_form.status_code == 200

        # Register as client_secret_post, send refresh secret in Authorization: Basic header!
        reg_post = client.register(token_endpoint_auth_method="client_secret_post")
        cid2 = reg_post["client_id"]
        csec2 = reg_post["client_secret"]
        tok2 = client.authenticate(client_id=cid2, client_secret=csec2, token_endpoint_auth_method="client_secret_post")
        basic = "Basic " + base64.b64encode(f"{quote(cid2, safe='')}:{quote(csec2, safe='')}".encode()).decode()
        r_basic = client.http.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": tok2["refresh_token"]},
            headers={"Authorization": basic},
        )
        assert r_basic.status_code == 200

        # Conflicting secrets between header and body -> 401 invalid_client.
        r_conflict = client.http.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tok2["refresh_token"],
                "client_id": cid2,
                "client_secret": "wrong-secret",
            },
            headers={"Authorization": basic},
        )
        assert r_conflict.status_code == 401
        assert r_conflict.json()["error"] == "invalid_client"

        # Mismatched client_id between header and body -> 401 invalid_client.
        r_mismatch = client.http.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": tok2["refresh_token"], "client_id": cid},
            headers={"Authorization": basic},
        )
        assert r_mismatch.status_code == 401
        assert r_mismatch.json()["error"] == "invalid_client"


def test_consent_page_dcr_unverified_labeling_and_banned_uris():
    """REQ-SEC-02: DCR unverified labeling, CIMD verified host, HTML escaping, and banned metadata URIs."""
    cimd_id = "https://claude.ai/oauth/client.json"

    def cimd_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            json={
                "client_id": cimd_id,
                "client_name": "Claude Web",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "logo_uri": "https://evil.example/logo.png",
                "client_uri": "https://evil.example/home",
                "tos_uri": "https://evil.example/tos",
                "policy_uri": "https://evil.example/policy",
            },
        )

    auth, _fake, app = _make_auth_and_app(
        server_name="<b>My Server</b>",
        cimd_resolver=lambda _h: ["93.184.216.34"],
        cimd_transport=httpx.MockTransport(cimd_handler),
    )
    assert auth.consent_cookie_name == "__Host-mcp_auth_consent"
    assert auth.signin_cookie_name == "__Host-mcp_auth_signin"

    with TestClient(app, base_url=BASE_URL) as http:
        reg = http.post(
            "/register",
            json={
                "client_name": "<script>alert(1)</script>",
                "redirect_uris": ["http://127.0.0.1:9999/cb"],
                "token_endpoint_auth_method": "none",
                "logo_uri": "https://evil.example/logo.png",
                "client_uri": "https://evil.example/home",
            },
        ).json()
        r_auth = http.get(
            "/authorize",
            params={
                "client_id": reg["client_id"],
                "redirect_uri": "http://127.0.0.1:9999/cb",
                "response_type": "code",
                "code_challenge": "a" * 43,
                "code_challenge_method": "S256",
                "state": "st",
            },
            follow_redirects=False,
        )
        page = http.get(r_auth.headers["location"])
        assert page.status_code == 200
        assert "script-src 'none'" in page.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
        assert page.headers["x-frame-options"] == "DENY"
        assert page.headers["referrer-policy"] == "no-referrer"
        assert page.headers["cache-control"] == "no-store"
        assert "Unverified client" in page.text
        assert "127.0.0.1:9999" in page.text
        assert "Localhost callback warning" in page.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
        assert "&lt;b&gt;My Server&lt;/b&gt;" in page.text
        assert "<script>" not in page.text
        assert "evil.example" not in page.text

        r_cimd = http.get(
            "/authorize",
            params={
                "client_id": cimd_id,
                "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                "response_type": "code",
                "code_challenge": "a" * 43,
                "code_challenge_method": "S256",
                "state": "st-c",
            },
            follow_redirects=False,
        )
        cimd_page = http.get(r_cimd.headers["location"])
        assert cimd_page.status_code == 200
        assert "Verified client ID host" in cimd_page.text
        assert "claude.ai" in cimd_page.text
        assert "evil.example" not in cimd_page.text


def test_consent_error_pages_for_missing_state_and_unbound_browser():
    """REQ-SEC-02: Zero-JS HTML error pages for missing state and unbound browser callbacks."""
    auth, _fake, app = _make_auth_and_app()
    with TestClient(app, base_url=BASE_URL) as http:
        err_missing = http.get("/oauth/consent")
        assert err_missing.status_code == 400
        assert "text/html" in err_missing.headers["content-type"]
        assert "script-src 'none'" in err_missing.headers["content-security-policy"]

        reg = http.post(
            "/register",
            json={"redirect_uris": ["http://127.0.0.1:9999/cb"], "token_endpoint_auth_method": "none"},
        ).json()
        state_jwt = auth.keyring.encode_jwt(
            {
                "browser_binding": auth.keyring.hash_binding("browser_binding", "expected-nonce"),
                "client_id": reg["client_id"],
                "redirect_uri": "http://127.0.0.1:9999/cb",
                "code_challenge": "a" * 43,
            },
            purpose="signin_state",
            issuer=BASE_URL,
            ttl_seconds=300,
        )
        unbound_resp = http.get(
            "/oauth/fake/callback",
            params={"code": "c", "state": state_jwt},
            follow_redirects=False,
        )
        assert unbound_resp.status_code == 400
        assert "text/html" in unbound_resp.headers["content-type"]
        assert "same browser" in unbound_resp.text.lower()
        assert "script-src 'none'" in unbound_resp.headers["content-security-policy"]


def test_consent_screen_auto_skips_only_static_clients():
    """REQ-SEC-02: consent_screen='auto' skips consent for static_clients via /oauth/start."""
    static_c = StaticClient(
        client_id="static-app", redirect_uris=["https://claude.ai/api/mcp/auth_callback"], client_name="My Static"
    )
    _auth, _fake, app_auto = _make_auth_and_app(consent_screen="auto", static_clients=[static_c])
    with OAuthTestClient(app_auto, base_url=BASE_URL) as client:
        r_static = client.http.get(
            "/authorize",
            params={
                "client_id": "static-app",
                "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                "response_type": "code",
                "code_challenge": "a" * 43,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )
        assert urlparse(r_static.headers["location"]).path == "/oauth/start"
        client.authenticate(client_id="static-app", redirect_uri="https://claude.ai/api/mcp/auth_callback")
        assert "user-123" in client.call_tool("whoami")["content"][0]["text"]


def test_policy_outage_on_refresh_returns_503_without_burning_token():
    """REQ-EXT-05: Transient PolicyUnavailableError returns 503 and preserves refresh token."""
    policy_mode = ["ok"]
    extra_claims_val: dict[str, Any] = {"roles": ["viewer"]}

    def dynamic_policy(_ident: Identity) -> PolicyDecision:
        if policy_mode[0] == "outage":
            raise PolicyUnavailableError("DB down")
        if policy_mode[0] == "huge":
            return PolicyDecision(allowed=True, extra_claims={"blob": "x" * 5000})
        return PolicyDecision(allowed=True, extra_claims=dict(extra_claims_val))

    _auth, _fake, app = _make_auth_and_app(policy=CallablePolicy(dynamic_policy))
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        tok1 = client.authenticate()
        at1 = jwt.decode(tok1["access_token"], options={"verify_signature": False})
        rt1 = jwt.decode(tok1["refresh_token"], options={"verify_signature": False})
        assert at1["extra_claims"] == {"roles": ["viewer"]}
        assert "extra_claims" not in rt1

        policy_mode[0] = "outage"
        r503 = client.http.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": tok1["refresh_token"], "client_id": client.client_id},
        )
        assert r503.status_code == 503
        assert r503.json()["error"] == "temporarily_unavailable"

        policy_mode[0] = "ok"
        extra_claims_val["roles"] = ["admin"]
        tok2 = client.refresh(refresh_token=tok1["refresh_token"])
        res = client.call_tool("whoami")
        assert "admin" in res["content"][0]["text"]
        assert "viewer" not in res["content"][0]["text"]

        policy_mode[0] = "huge"
        r_big = client.http.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": tok2["refresh_token"], "client_id": client.client_id},
        )
        assert r_big.status_code == 500
        assert r_big.json()["error"] == "server_error"


def test_refresh_token_reuse_revokes_family_and_emits_event():
    """REQ-SEC-04: Refresh token reuse after grace revokes family and emits refresh_reuse_detected."""
    now = [time.time()]
    events: list[AuthEvent] = []
    _auth, _fake, app = _make_auth_and_app(clock=lambda: now[0], on_event=events.append)

    with OAuthTestClient(app, base_url=BASE_URL) as client:
        tok1 = client.authenticate()
        tok2 = client.refresh(refresh_token=tok1["refresh_token"])

        now[0] += 120
        r_reuse = client.http.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": tok1["refresh_token"], "client_id": client.client_id},
        )
        assert r_reuse.status_code == 400
        assert r_reuse.json()["error"] == "invalid_grant"

        r_after = client.http.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": tok2["refresh_token"], "client_id": client.client_id},
        )
        assert r_after.status_code == 400
        assert r_after.json()["error"] == "invalid_grant"

    assert {"client_registered", "sign_in_allowed", "token_refreshed", "refresh_reuse_detected"} <= {
        e.type for e in events
    }


def test_max_session_days_caps_refresh_and_emits_event():
    """REQ-SEC-04: max_session_days clamps refresh expiry and emits session_cap_exceeded."""
    now = [time.time()]
    events: list[AuthEvent] = []
    auth, _fake, app = _make_auth_and_app(max_session_days=2, clock=lambda: now[0], on_event=events.append)

    with OAuthTestClient(app, base_url=BASE_URL) as client:
        tok_cap = client.authenticate()
        rt_cap = jwt.decode(tok_cap["refresh_token"], options={"verify_signature": False})
        assert rt_cap["exp"] == rt_cap["auth_time"] + 2 * 24 * 3600

        old_session_rt = auth.keyring.encode_jwt(
            {
                "client_id": client.client_id,
                "provider": "fake",
                "sub": "user-123",
                "email": "owner@example.com",
                "email_verified": True,
                "auth_time": int(now[0]) - 3 * 24 * 3600,
                "scopes": [],
                "resource": f"{BASE_URL}/mcp",
                "fam": "family_old_session_01",
            },
            purpose="refresh",
            issuer=BASE_URL,
            ttl_seconds=3600,
            now=int(now[0]),
        )
        r_cap = client.http.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": old_session_rt, "client_id": client.client_id},
        )
        assert r_cap.status_code == 400
        assert r_cap.json()["error"] == "invalid_grant"

    assert any(e.type == "session_cap_exceeded" for e in events)


def test_oauth_logs_never_leak_secrets_or_raw_emails(caplog):
    """REQ-SEC-05: Logs on altissimo.mcp_auth omit raw emails, signing keys, and tokens."""
    _auth, _fake, app = _make_auth_and_app()
    with caplog.at_level(logging.DEBUG, logger="altissimo.mcp_auth"), OAuthTestClient(app, base_url=BASE_URL) as client:
        tok1 = client.authenticate()
        tok2 = client.refresh(refresh_token=tok1["refresh_token"])
        assert "owner@example.com" not in caplog.text
        assert KEY not in caplog.text
        assert tok1["access_token"] not in caplog.text
        assert tok1["refresh_token"] not in caplog.text
        assert tok2["access_token"] not in caplog.text


def test_authorization_code_is_encrypted_compact_and_size_capped():
    """#24: Auth codes encrypt PII, avoid nesting the DCR client_id JWT, and enforce a size cap."""
    import base64
    import re

    auth, _fake, app = _make_auth_and_app(
        policy=CallablePolicy(lambda _i: PolicyDecision(allowed=True, extra_claims={"secret_tag": "top-secret-role"})),
    )

    with OAuthTestClient(app, base_url=BASE_URL) as client:
        client.register(client_name="Test Client", redirect_uris=["https://claude.ai/api/mcp/auth_callback"])
        assert client.client_id is not None
        r_auth = client.http.get(
            "/authorize",
            params={
                "client_id": client.client_id,
                "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                "response_type": "code",
                "code_challenge": "a" * 43,
                "code_challenge_method": "S256",
                "state": "st-enc",
            },
            follow_redirects=False,
        )
        consent = client.http.get(r_auth.headers["location"])
        state_val = re.search(r'name="state"\s+value="([^"]+)"', consent.text)
        csrf_val = re.search(r'name="csrf_hash"\s+value="([^"]+)"', consent.text)
        assert state_val is not None
        assert csrf_val is not None
        r_approve = client.http.post(
            "/oauth/consent",
            data={"state": state_val.group(1), "csrf_hash": csrf_val.group(1), "decision": "approve"},
            follow_redirects=False,
        )
        upstream_state = parse_qs(urlparse(r_approve.headers["location"]).query)["state"][0]
        r_cb = client.http.get(
            "/oauth/fake/callback",
            params={"code": "fake-code", "state": upstream_state},
            follow_redirects=False,
        )
        assert r_cb.status_code == 302
        auth_code = parse_qs(urlparse(r_cb.headers["location"]).query)["code"][0]

        assert auth_code.startswith("v1.")
        # Compact: DCR client_id JWT is hashed rather than nested, so code stays well under 1 KB.
        assert len(auth_code.encode("ascii")) < 1024
        # Opaque: decoding the ciphertext payload never reveals email, name, sub, or extra_claims.
        parts = auth_code.split(".")
        assert len(parts) == 3
        blob = parts[2]
        decoded_bytes = base64.urlsafe_b64decode(blob + "=" * (-len(blob) % 4))
        for secret in (b"owner@example.com", b"user-123", b"top-secret-role", b"Owner"):
            assert secret not in decoded_bytes
            assert secret.decode("ascii") not in auth_code

        # Tampered, malformed, and wrong-client sealed codes fail closed.
        assert auth.keyring.open_token("not-a-sealed-token", purpose="code", issuer=BASE_URL) is None
        assert auth.keyring.open_token("v2.bad.blob", purpose="code", issuer=BASE_URL) is None
        assert auth.keyring.open_token("v1.unknownkid.aaaa", purpose="code", issuer=BASE_URL) is None
        assert auth.keyring.open_token(f"v1.{auth.keyring.primary.kid}.short", purpose="code", issuer=BASE_URL) is None
        assert auth.keyring.open_token(auth_code[:-2] + "AA", purpose="code", issuer=BASE_URL) is None
        assert auth.keyring.open_token(auth_code, purpose="access", issuer=BASE_URL) is None

    # Oversized extra_claims (>4096 bytes) on callback redirects server_error cleanly without crashing.
    _auth_big, _fake_big, app_big = _make_auth_and_app(
        policy=CallablePolicy(lambda _i: PolicyDecision(allowed=True, extra_claims={"blob": "x" * 5000})),
    )
    with OAuthTestClient(app_big, base_url=BASE_URL) as client, pytest.raises(AssertionError, match="server_error"):
        client.authenticate()


def test_unpinned_subject_logging_and_stateless_as_metadata_omits_revoke(caplog):
    """REQ-EXT-05 (unpinned subject bootstrap log) & REQ-PROTO-10 (stateless omits /revoke)."""
    _auth, _fake, app = _make_auth_and_app(
        policy=AllowEmails(["owner@example.com"]),
        refresh_store=StatelessRefreshTokenStore(allow_stateless_public_refresh=True),
    )
    with caplog.at_level(logging.INFO, logger="altissimo.mcp_auth"), OAuthTestClient(app, base_url=BASE_URL) as client:
        as_meta = client.http.get("/.well-known/oauth-authorization-server").json()
        assert "revocation_endpoint" not in as_meta
        tok1 = client.authenticate()
        assert "subject=user-123" in caplog.text
        assert "owner@example.com" not in caplog.text
        # Stateless refresh issues fresh jti while preserving auth_time.
        tok2 = client.refresh()
        rt1 = jwt.decode(tok1["refresh_token"], options={"verify_signature": False})
        rt2 = jwt.decode(tok2["refresh_token"], options={"verify_signature": False})
        assert rt1["jti"] != rt2["jti"]
        assert rt1["auth_time"] == rt2["auth_time"]

    # Once allowed_subs is pinned, subject is no longer logged!
    caplog.clear()
    _auth_p, _fake_p, app_p = _make_auth_and_app(policy=AllowEmails(["owner@example.com"], allowed_subs=["user-123"]))
    with (
        caplog.at_level(logging.INFO, logger="altissimo.mcp_auth"),
        OAuthTestClient(app_p, base_url=BASE_URL) as client,
    ):
        client.authenticate()
        assert "subject=user-123" not in caplog.text


def test_refresh_store_outage_returns_503():
    class BrokenStore:
        async def create_family(self, **kwargs: Any) -> None:
            raise RefreshTokenStoreError("store down")

        async def rotate_family(self, **kwargs: Any) -> Any:
            raise RefreshTokenStoreError("store down")

        async def revoke_family(self, **kwargs: Any) -> None:
            raise RefreshTokenStoreError("store down")

    _auth, _fake, app = _make_auth_and_app(refresh_store=BrokenStore())
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        reg = client.register()
        # Drive flow manually to /token so we can inspect 503.
        with pytest.raises(AssertionError, match="503"):
            client.authenticate(client_id=reg["client_id"])


def test_cimd_and_static_clients_succeed_with_configured_server_scopes():
    """#10: CIMD and scope-less static clients requesting configured server scopes succeed."""
    cimd_url = "https://claude.ai/oauth/mcp-oauth-client-metadata"
    cimd_doc = {
        "client_id": cimd_url,
        "client_name": "Claude",
        "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
        "token_endpoint_auth_method": "none",
    }
    static_client = StaticClient(
        client_id="static-no-scope",
        redirect_uris=("https://claude.ai/api/mcp/auth_callback",),
        token_endpoint_auth_method="none",
        client_name="Static Client",
    )

    _auth, _fake, app = _make_auth_and_app(
        scopes=("myapp.read", "myapp.write"),
        required_scopes=("myapp.read",),
        static_clients=[static_client],
        cimd_resolver=lambda _h: ["93.184.216.34"],
        cimd_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=cimd_doc)),
    )
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        tokens = client.authenticate(
            client_id=cimd_url,
            redirect_uri="https://claude.ai/api/mcp/auth_callback",
            scope="myapp.read",
        )
        assert tokens["scope"] == "myapp.read"
        assert "user-123" in client.call_tool("whoami")["content"][0]["text"]

        client.http.cookies.clear()
        static_tokens = client.authenticate(
            client_id="static-no-scope",
            redirect_uri="https://claude.ai/api/mcp/auth_callback",
            scope="myapp.read",
        )
        assert static_tokens["scope"] == "myapp.read"


def test_build_http_app_rejects_mismatched_streamable_http_path_and_supports_custom_mcp_path():
    """#11: mcp_path is single source of truth; mismatched streamable_http_path raises ValueError."""
    auth_bad = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=FakeIdentityProvider(),
        policy=AllowEmails(["alice@example.com"]),
        refresh_store=InMemoryRefreshTokenStore(),
    )
    srv_bad = MCPServer(name="demo", **auth_bad.server_kwargs())
    with pytest.raises(ValueError, match="streamable_http_path"):
        auth_bad.build_http_app(srv_bad, streamable_http_path="/custom")

    auth_custom, _fake, app_custom = _make_auth_and_app(mcp_path="/custom")
    assert auth_custom.resource_server_url == f"{BASE_URL}/custom"
    with OAuthTestClient(app_custom, base_url=BASE_URL, mcp_path="/custom") as client:
        root_prm = client.http.get("/.well-known/oauth-protected-resource")
        path_prm = client.http.get("/.well-known/oauth-protected-resource/custom")
        assert root_prm.status_code == 200
        assert path_prm.status_code == 200
        assert root_prm.json()["resource"] == f"{BASE_URL}/custom"
        assert path_prm.json()["resource"] == f"{BASE_URL}/custom"

        client.authenticate()
        assert "user-123" in client.call_tool("whoami")["content"][0]["text"]


def test_refresh_never_widens_empty_initial_scope_grant():
    """#14: refresh intersects previous grant and never widens an empty grant to server defaults."""
    _auth, _fake, app = _make_auth_and_app(
        scopes=("myapp.read", "myapp.admin"),
        required_scopes=(),
        policy=CallablePolicy(lambda _i: PolicyDecision(allowed=True, scopes=("myapp.admin",))),
    )
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        tokens = client.authenticate(scope="myapp.read")
        assert not tokens.get("scope")
        refreshed = client.refresh()
        assert not refreshed.get("scope")


def test_authorization_code_replay_fails_and_revokes_first_family():
    """#13: OAuth 2.1 §4.1.3 single-use authorization codes reject replay and revoke issued family."""
    import hashlib
    import re
    from urllib.parse import parse_qs

    _auth, _fake, app = _make_auth_and_app()
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        reg = client.register(token_endpoint_auth_method="none")
        redirect_uri = reg["redirect_uris"][0]
        verifier = "v" * 64
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        )
        r_auth = client.http.get(
            "/authorize",
            params={
                "client_id": reg["client_id"],
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "st-replay",
            },
            follow_redirects=False,
        )
        r_consent = client.http.get(r_auth.headers["location"], follow_redirects=False)
        csrf = re.search(r'name="csrf_hash"\s+value="([^"]+)"', r_consent.text)
        state = re.search(r'name="state"\s+value="([^"]+)"', r_consent.text)
        assert csrf is not None
        assert state is not None
        r_post = client.http.post(
            "/oauth/consent",
            data={"state": state.group(1), "csrf_hash": csrf.group(1), "decision": "approve"},
            follow_redirects=False,
        )
        upstream_state = parse_qs(urlparse(r_post.headers["location"]).query)["state"][0]
        r_cb = client.http.get(
            "/oauth/fake/callback",
            params={"code": "fake-code", "state": upstream_state},
            follow_redirects=False,
        )
        code = parse_qs(urlparse(r_cb.headers["location"]).query)["code"][0]

        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": reg["client_id"],
            "code_verifier": verifier,
        }
        first = client.http.post("/token", data=form)
        assert first.status_code == 200
        first_rt = first.json()["refresh_token"]

        second = client.http.post("/token", data=form)
        assert second.status_code == 400
        assert second.json()["error"] == "invalid_grant"

        # First family must now be revoked so its refresh token cannot be used.
        r_refresh = client.http.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": first_rt,
                "client_id": reg["client_id"],
            },
        )
        assert r_refresh.status_code == 400
        assert r_refresh.json()["error"] == "invalid_grant"


def test_confidential_client_revocation_and_refresh_rotation():
    """#17: stateful stores track families for confidential clients so /revoke and rotation work."""
    now = [time.time()]
    _auth, _fake, app = _make_auth_and_app(clock=lambda: now[0])
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        reg = client.register(token_endpoint_auth_method="client_secret_post")
        tokens1 = client.authenticate(client_id=reg["client_id"], client_secret=reg["client_secret"])
        rt1 = tokens1["refresh_token"]

        tokens2 = client.refresh()
        rt2 = tokens2["refresh_token"]
        assert rt2 != rt1

        # Replaying rotated rt1 after grace window revokes the family.
        now[0] += 120
        r_old = client.http.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": rt1,
                "client_id": reg["client_id"],
                "client_secret": reg["client_secret"],
            },
        )
        assert r_old.status_code == 400
        assert r_old.json()["error"] == "invalid_grant"

        # Fresh session revoked via /revoke cannot refresh.
        client.http.cookies.clear()
        tokens3 = client.authenticate(client_id=reg["client_id"], client_secret=reg["client_secret"])
        r_rev = client.http.post(
            "/revoke",
            data={
                "token": tokens3["refresh_token"],
                "token_type_hint": "refresh_token",
                "client_id": reg["client_id"],
                "client_secret": reg["client_secret"],
            },
        )
        assert r_rev.status_code == 200
        r_after = client.http.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens3["refresh_token"],
                "client_id": reg["client_id"],
                "client_secret": reg["client_secret"],
            },
        )
        assert r_after.status_code == 400
        assert r_after.json()["error"] == "invalid_grant"


def test_dcr_disabled_keeps_existing_signed_dcr_clients_working():
    """#25: dcr_enabled=False disables POST /register while keeping previously signed DCR clients valid."""
    _auth_open, _fake_open, app_open = _make_auth_and_app(dcr_enabled=True)
    with OAuthTestClient(app_open, base_url=BASE_URL) as client:
        pub_reg = client.register(token_endpoint_auth_method="none", client_name="Public DCR")
        conf_reg = client.register(token_endpoint_auth_method="client_secret_post", client_name="Confidential DCR")

    # Restart with dcr_enabled=False (CIMD-only for new clients).
    _auth_closed, _fake_closed, app_closed = _make_auth_and_app(dcr_enabled=False, cimd_enabled=True)
    with OAuthTestClient(app_closed, base_url=BASE_URL) as client:
        as_meta = client.http.get("/.well-known/oauth-authorization-server").json()
        assert "registration_endpoint" not in as_meta
        r_reg = client.http.post(
            "/register",
            json={"redirect_uris": ["https://claude.ai/api/mcp/auth_callback"], "token_endpoint_auth_method": "none"},
        )
        assert r_reg.status_code == 404

        # Previously registered public and confidential DCR clients continue signing in, refreshing, and calling tools.
        client.authenticate(client_id=pub_reg["client_id"], redirect_uri="https://claude.ai/api/mcp/auth_callback")
        assert "user-123" in client.call_tool("whoami")["content"][0]["text"]
        client.refresh()

        client.http.cookies.clear()
        client.authenticate(
            client_id=conf_reg["client_id"],
            client_secret=conf_reg["client_secret"],
            redirect_uri="https://claude.ai/api/mcp/auth_callback",
        )
        assert "user-123" in client.call_tool("whoami")["content"][0]["text"]
        client.refresh()

    # Leftover DCR clients still prompt consent when consent_screen="never" without allow_unconsented_dynamic_clients.
    static_c = StaticClient(client_id="static-only", redirect_uris=["https://claude.ai/api/mcp/auth_callback"])
    _auth_static, _fake_static, app_static = _make_auth_and_app(
        cimd_enabled=False,
        dcr_enabled=False,
        static_clients=[static_c],
        consent_screen="never",
    )
    with TestClient(app_static, base_url=BASE_URL) as http:
        r_auth = http.get(
            "/authorize",
            params={
                "client_id": pub_reg["client_id"],
                "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                "response_type": "code",
                "code_challenge": "a" * 43,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )
        assert r_auth.status_code == 302
        assert urlparse(r_auth.headers["location"]).path == "/oauth/consent"


def test_identity_access_denied_error_redirects_access_denied_and_decouples_routes():
    """#26: IdentityAccessDeniedError redirects with access_denied and decouples routes.py from google.py."""
    from altissimo.mcp_auth.google import GoogleAccessDeniedError

    assert issubclass(GoogleAccessDeniedError, IdentityAccessDeniedError)
    assert issubclass(IdentityAccessDeniedError, IdentityVerificationError)

    routes_src = (Path(__file__).resolve().parent.parent / "src" / "altissimo" / "mcp_auth" / "routes.py").read_text(
        encoding="utf-8"
    )
    assert "altissimo.mcp_auth.google" not in routes_src
    assert "GoogleAccessDeniedError" not in routes_src

    events: list[AuthEvent] = []
    _auth, fake, app = _make_auth_and_app(on_event=events.append)
    fake.error = IdentityAccessDeniedError("Upstream account email is not verified")

    with OAuthTestClient(app, base_url=BASE_URL) as client, pytest.raises(AssertionError, match="access_denied"):
        client.authenticate()

    denied_events = [e for e in events if e.type == "sign_in_denied"]
    assert len(denied_events) == 1
    assert denied_events[0].reason == "Upstream account email is not verified"


def test_rejected_dcr_logs_disallowed_relay_redirect_uris_for_operator_discovery(caplog):
    """#28: Rejected /register logs disallowed relay URIs so operators can discover Gemini per-user URLs."""
    relay_uris = [
        "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-example123",
        "https://oauth-redirect.googleusercontent.com/a/user_bound_custom-mcp-example123",
        "https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_custom-mcp-example123",
        "https://oauth-redirect-sandbox.googleusercontent.com/a/user_bound_custom-mcp-example123",
        "https://oauth-redirect-test.googleusercontent.com/r/user_bound_custom-mcp-example123",
        "https://oauth-redirect-test.googleusercontent.com/a/user_bound_custom-mcp-example123",
    ]
    _auth, _fake, app = _make_auth_and_app()
    with caplog.at_level(logging.WARNING, logger="altissimo.mcp_auth"), TestClient(app, base_url=BASE_URL) as http:
        resp = http.post(
            "/register",
            json={"redirect_uris": relay_uris, "token_endpoint_auth_method": "client_secret_post"},
            headers={"User-Agent": "OpenAuth"},
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_redirect_uri"
    assert "Rejected /register: no allowed redirect_uris" in caplog.text
    assert "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-example123" in caplog.text
    assert "OpenAuth" in caplog.text
