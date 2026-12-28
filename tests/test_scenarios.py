"""End-to-end acceptance tests for all six adoption scenarios (S1-S6) without monkeypatching."""

from __future__ import annotations

import json
import threading
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from asgiref.sync import sync_to_async
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from mcp.server.mcpserver import MCPServer
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from altissimo.mcp_auth import (
    AllowDomains,
    AllowEmails,
    CallablePolicy,
    GoogleIdentityProvider,
    Identity,
    IdentityVerificationError,
    InMemoryRefreshTokenStore,
    MCPAuth,
    OIDCIdentityProvider,
    PolicyDecision,
    PolicyUnavailableError,
    StatelessRefreshTokenStore,
    StaticClient,
    current_identity,
    email_log_id,
    wrap_asgi,
)
from altissimo.mcp_auth.testing import FakeIdentityProvider, OAuthTestClient, assert_identity_provider_contract

KEY = "s" * 48
BASE_URL = "https://app.example.com"


def test_s1_greenfield_hello_world():
    """S1: Minimal ~10-line hello_world MCP server using MCPAuth + current_identity()."""
    auth = MCPAuth(
        base_url="http://127.0.0.1:8000",
        signing_keys=KEY,
        identity_provider=FakeIdentityProvider(),
        policy=AllowEmails(["owner@example.com"]),
    )
    server = MCPServer(name="hello-world", **auth.server_kwargs())

    @server.tool()
    def hello_world() -> str:
        ident = current_identity()
        return f"Hello, {ident.email} ({ident.subject})!"

    app = auth.build_http_app(server, host="127.0.0.1")
    with OAuthTestClient(app, base_url="http://127.0.0.1:8000") as client:
        client.authenticate(redirect_uri="http://127.0.0.1:54321/cb")
        res = client.call_tool("hello_world")
        assert res["content"][0]["text"] == "Hello, owner@example.com (user-123)!"


def test_s2_single_owner_cloud_run_with_outer_health_wrapper_and_email_log_id():
    """S2: Single-owner Cloud Run server with from_env(prefix=...), custom outer /health, and email_log_id."""
    env = {
        "DEMO_MCP_BASE_URL": BASE_URL,
        "DEMO_MCP_SIGNING_KEY": KEY,
        "DEMO_MCP_ALLOWED_EMAILS": "owner@example.com",
        "DEMO_MCP_REFRESH_STORE": "memory",
    }
    auth = MCPAuth.from_env(
        prefix="DEMO_MCP_",
        env=env,
        server_name="Demo Service",
        default_firestore_collection="demo_refresh_families",
        identity_provider=FakeIdentityProvider(),
    )
    server = MCPServer(name="demo", **auth.server_kwargs())

    @server.tool()
    def ping() -> str:
        return current_identity().subject

    inner_app = auth.build_http_app(server, host="0.0.0.0")

    # Outer app middleware serves /health with custom version payload outside DNS-rebinding Host checks.
    async def outer_app(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http" and scope["path"] == "/health":
            resp = JSONResponse({"ok": True, "service": "demo", "version": "1.0.0"})
            await resp(scope, receive, send)
            return
        await inner_app(scope, receive, send)

    with OAuthTestClient(outer_app, base_url=BASE_URL) as client:
        health = client.http.get("/health", headers={"Host": "internal-probe"})
        assert health.status_code == 200
        assert health.json() == {"ok": True, "service": "demo", "version": "1.0.0"}
        client.authenticate()
        assert client.call_tool("ping")["content"][0]["text"] == "user-123"

    assert email_log_id("owner@example.com", KEY) == auth.email_log_id("OWNER@example.com")


def test_s3_workspace_multi_user_conditional_hd_dynamic_roles_sync_tool_and_static_client():
    """S3: Google enforce_hd_for_domains + sync CallablePolicy + sync def tool + static_clients + custom scope."""
    users_db: dict[str, list[str]] = {
        "sub-org": ["editor"],
        "sub-ext": ["viewer"],
    }
    seen_policy_threads: list[int] = []
    main_thread = threading.get_ident()

    def check_user_sync(ident: Identity) -> PolicyDecision:
        seen_policy_threads.append(threading.get_ident())
        roles = users_db.get(ident.subject)
        if roles is None:
            return PolicyDecision(allowed=False, reason="Unknown workspace user")
        return PolicyDecision(allowed=True, extra_claims={"roles": list(roles)})

    next_claims: dict[str, Any] = {}

    def google_token_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id_token": "google-id-tok"})

    client_secret_json = json.dumps({"web": {"client_id": "g-id", "client_secret": "g-sec"}})
    google_provider = GoogleIdentityProvider.from_client_secret_json(
        client_secret_json,
        enforce_hd_for_domains=["example.org"],
        verify_id_token=lambda _tok, _aud: dict(next_claims),
        transport=httpx.MockTransport(google_token_handler),
    )

    static_legacy = StaticClient(
        client_id="legacy-claude",
        redirect_uris=["https://claude.ai/api/mcp/auth_callback"],
        client_name="Legacy Connector",
        token_endpoint_auth_method="none",
    )

    auth = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=google_provider,
        policy=CallablePolicy(check_user_sync),
        refresh_store=InMemoryRefreshTokenStore(),
        scopes=["myapp.read"],
        static_clients=[static_legacy],
    )
    server = MCPServer(name="workspace", **auth.server_kwargs())

    # Synchronous `def` tool reading current_identity().claims["roles"] and .subject!
    @server.tool()
    def my_profile() -> dict[str, Any]:
        ident = current_identity()
        return {"subject": ident.subject, "roles": ident.claims["roles"], "domain": ident.domain}

    app = auth.build_http_app(server, host="0.0.0.0")

    def complete_google_flow(client: OAuthTestClient, *, client_id: str, claims: dict[str, Any]) -> dict[str, Any]:
        next_claims.clear()
        next_claims.update(claims)
        # Capture nonce from the Google authorize URL automatically via intercepting consent -> callback.
        import base64
        import hashlib
        import html
        import re
        import secrets
        from urllib.parse import parse_qs, urlparse

        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        r1 = client.http.get(
            "/authorize",
            params={
                "client_id": client_id,
                "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "st",
            },
            follow_redirects=False,
        )
        page = client.http.get(r1.headers["location"])
        m_st = re.search(r'name="state"\s+value="([^"]*)"', page.text)
        m_csrf = re.search(r'name="csrf_hash"\s+value="([^"]*)"', page.text)
        assert m_st is not None
        assert m_csrf is not None
        st = html.unescape(m_st.group(1))
        csrf = html.unescape(m_csrf.group(1))
        r2 = client.http.post(
            "/oauth/consent", data={"state": st, "csrf_hash": csrf, "decision": "approve"}, follow_redirects=False
        )
        g_qs = parse_qs(urlparse(r2.headers["location"]).query)
        next_claims["nonce"] = g_qs["nonce"][0]
        r3 = client.http.get(
            "/oauth/google/callback", params={"code": "gcode", "state": g_qs["state"][0]}, follow_redirects=False
        )
        cb_qs = parse_qs(urlparse(r3.headers["location"]).query)
        if "error" in cb_qs:
            return {"error": cb_qs["error"][0]}
        tok = client.http.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": cb_qs["code"][0],
                "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                "client_id": client_id,
                "code_verifier": verifier,
            },
        )
        assert tok.status_code == 200
        return tok.json()

    with OAuthTestClient(app, base_url=BASE_URL, provider_name="google") as client:
        # 1. Consumer @example.org account without hd is blocked!
        denied = complete_google_flow(
            client,
            client_id="legacy-claude",
            claims={
                "iss": "https://accounts.google.com",
                "sub": "sub-org",
                "email": "u@example.org",
                "email_verified": True,
            },
        )
        assert denied == {"error": "access_denied"}

        # 2. Valid Workspace @example.org account signs in via legacy static client.
        tokens = complete_google_flow(
            client,
            client_id="legacy-claude",
            claims={
                "iss": "https://accounts.google.com",
                "sub": "sub-org",
                "email": "u@example.org",
                "email_verified": True,
                "hd": "example.org",
            },
        )
        res = client.call_tool("my_profile", access_token=tokens["access_token"])
        assert '"editor"' in res["content"][0]["text"]
        assert '"sub-org"' in res["content"][0]["text"]
        # Sync policy ran on a worker thread, not on the main event-loop thread!
        assert any(tid != main_thread for tid in seen_policy_threads)

        # 3. Role update takes effect on refresh; account removal fails refresh with invalid_grant.
        users_db["sub-org"] = ["admin"]
        refreshed = client.refresh(refresh_token=tokens["refresh_token"], client_id="legacy-claude")
        res2 = client.call_tool("my_profile", access_token=refreshed["access_token"])
        assert '"admin"' in res2["content"][0]["text"]

        del users_db["sub-org"]
        revoked_resp = client.http.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refreshed["refresh_token"],
                "client_id": "legacy-claude",
            },
        )
        assert revoked_resp.status_code == 400
        assert revoked_resp.json()["error"] == "invalid_grant"

        # 4. External @gmail.com collaborator in DB is allowed!
        ext_tokens = complete_google_flow(
            client,
            client_id="legacy-claude",
            claims={
                "iss": "https://accounts.google.com",
                "sub": "sub-ext",
                "email": "partner@gmail.com",
                "email_verified": True,
            },
        )
        ext_res = client.call_tool("my_profile", access_token=ext_tokens["access_token"])
        assert '"viewer"' in ext_res["content"][0]["text"]


def test_s4_cohosted_django_asgi_sync_runner_public_paths_and_sync_to_async_identity():
    """S4: Co-hosted ASGI app with sync_runner=sync_to_async, wrap_asgi, public_paths(), and sync_to_async identity."""
    sync_runner_invocations = [0]

    async def django_style_sync_runner(fn: Any) -> Any:
        sync_runner_invocations[0] += 1
        return await sync_to_async(fn, thread_sensitive=True)()

    auth = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=FakeIdentityProvider(),
        policy=CallablePolicy(lambda ident: ident.email == "owner@example.com"),
        refresh_store=InMemoryRefreshTokenStore(),
        scopes=["myapp.admin"],
        sync_runner=django_style_sync_runner,
    )
    server = MCPServer(name="cohosted", **auth.server_kwargs())

    def _read_ident_sync() -> dict[str, Any]:
        ident = current_identity()
        return {"subject": ident.subject, "email": ident.email}

    @server.tool()
    async def check_async_and_sync_to_async() -> dict[str, Any]:
        direct = current_identity()
        ts_true = await sync_to_async(_read_ident_sync, thread_sensitive=True)()
        ts_false = await sync_to_async(_read_ident_sync, thread_sensitive=False)()
        return {"direct": direct.subject, "ts_true": ts_true["subject"], "ts_false": ts_false["subject"]}

    @server.tool()
    def check_sync_def() -> str:
        return current_identity().subject

    mcp_app = auth.build_http_app(server, host="0.0.0.0", json_response=True)

    # Simulated Django fallback ASGI app.
    django_app = Starlette(routes=[Route("/admin/health", lambda _r: JSONResponse({"django": True}))])

    # wrap_asgi with mcp_app=None passes everything straight through to fallback_app.
    assert wrap_asgi(django_app, None) is django_app

    combined = auth.wrap_asgi(django_app, mcp_app)

    # public_paths() parity check for Terraform / IAP bypass rules.
    paths = auth.public_paths()
    assert paths.exact == ("/mcp", "/authorize", "/token", "/register", "/revoke")
    assert paths.prefixes == ("/mcp/", "/.well-known/oauth-", "/oauth/")
    assert auth.is_auth_or_mcp_path("/mcp")
    assert auth.is_auth_or_mcp_path("/oauth/fake/callback")
    assert auth.is_auth_or_mcp_path("/.well-known/oauth-protected-resource/mcp")
    assert not auth.is_auth_or_mcp_path("/admin/health")

    with OAuthTestClient(combined, base_url=BASE_URL) as client:
        # Non-MCP path goes to Django app!
        dj = client.http.get("/admin/health")
        assert dj.status_code == 200
        assert dj.json() == {"django": True}

        # MCP sign-in uses django_style_sync_runner and works across async, sync def, and sync_to_async(True/False)!
        client.authenticate()
        assert sync_runner_invocations[0] >= 1

        res_async = client.call_tool("check_async_and_sync_to_async")
        parsed = json.loads(res_async["content"][0]["text"])
        assert parsed == {"direct": "user-123", "ts_true": "user-123", "ts_false": "user-123"}

        res_sync = client.call_tool("check_sync_def")
        assert res_sync["content"][0]["text"] == "user-123"


def test_s5_standalone_service_with_async_http_auth_api_and_503_outage():
    """S5: Async CallablePolicy querying an internal HTTP API -> 503 on refresh outage + stateless opt-in."""
    api_state = {"status": 200, "allowed": True}

    def internal_api(_req: httpx.Request) -> httpx.Response:
        if api_state["status"] != 200:
            return httpx.Response(api_state["status"])
        return httpx.Response(200, json={"allowed": api_state["allowed"], "tier": "pro"})

    async def check_internal_api(ident: Identity) -> PolicyDecision:
        async with httpx.AsyncClient(transport=httpx.MockTransport(internal_api)) as http:
            resp = await http.get(f"https://authz.internal/users/{ident.subject}")
        if resp.status_code >= 500:
            raise PolicyUnavailableError("Internal authz API returned 5xx")
        data = resp.json()
        return PolicyDecision(allowed=bool(data["allowed"]), extra_claims={"tier": data["tier"]})

    auth = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=FakeIdentityProvider(),
        policy=CallablePolicy(check_internal_api),
        refresh_store=StatelessRefreshTokenStore(allow_stateless_public_refresh=True),
        scopes=["svc.read"],
    )
    server = MCPServer(name="svc", **auth.server_kwargs())

    @server.tool()
    def tier() -> str:
        return str(current_identity().claims.get("tier"))

    app = auth.build_http_app(server, host="0.0.0.0")
    with OAuthTestClient(app, base_url=BASE_URL) as client:
        tok = client.authenticate()
        assert client.call_tool("tier")["content"][0]["text"] == "pro"

        api_state["status"] = 503
        r503 = client.http.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": client.client_id},
        )
        assert r503.status_code == 503
        assert r503.json()["error"] == "temporarily_unavailable"

        api_state["status"] = 200
        client.refresh(refresh_token=tok["refresh_token"])
        assert client.call_tool("tier")["content"][0]["text"] == "pro"


async def test_s6_custom_github_provider_and_generic_oidc_okta_and_entra():
    """S6: Custom non-OIDC GitHub provider (<=100 lines) + OIDCIdentityProvider (Okta & Entra ID)."""

    class GitHubIdentityProvider:
        def __init__(self, *, client_id: str, client_secret: str, transport: httpx.AsyncBaseTransport) -> None:
            self._client_id = client_id
            self._client_secret = client_secret
            self._transport = transport

        @property
        def name(self) -> str:
            return "github"

        async def build_authorize_url(
            self,
            *,
            state: str,
            redirect_uri: str,
            code_challenge: str | None = None,
            nonce: str | None = None,
        ) -> str:
            params = {
                "client_id": self._client_id,
                "redirect_uri": redirect_uri,
                "scope": "read:user user:email",
                "state": state,
            }
            return f"https://github.com/login/oauth/authorize?{urlencode(params)}"

        async def exchange_code(
            self,
            *,
            code: str,
            redirect_uri: str,
            code_verifier: str | None = None,
            nonce: str | None = None,
        ) -> Identity:
            async with httpx.AsyncClient(transport=self._transport) as http:
                tok = await http.post(
                    "https://github.com/login/oauth/access_token",
                    data={"code": code},
                    headers={"Accept": "application/json"},
                )
                if tok.status_code != 200 or "access_token" not in tok.json():
                    raise IdentityVerificationError("GitHub token exchange failed")
                user = (
                    await http.get(
                        "https://api.github.com/user", headers={"Authorization": f"Bearer {tok.json()['access_token']}"}
                    )
                ).json()
            return Identity(
                provider="github",
                subject=str(user["id"]),
                email=user["email"],
                email_verified=True,
                name=user["login"],
            )

    def gh_handler(req: httpx.Request) -> httpx.Response:
        if "access_token" in str(req.url):
            if "code=bad" in req.content.decode():
                return httpx.Response(400, json={"error": "bad_code"})
            return httpx.Response(200, json={"access_token": "gho_test"})
        return httpx.Response(200, json={"id": 98765, "login": "octocat", "email": "octocat@github.com"})

    gh = GitHubIdentityProvider(client_id="gh-id", client_secret="gh-sec", transport=httpx.MockTransport(gh_handler))
    ident = await assert_identity_provider_contract(gh, valid_code="good", invalid_code="bad")
    assert ident.provider == "github"
    assert ident.subject == "98765"

    # Full MCP sign-in flow with custom GitHub provider (callback is /oauth/github/callback).
    auth_gh = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=gh,
        policy=AllowEmails(["octocat@github.com"]),
        refresh_store=InMemoryRefreshTokenStore(),
    )
    assert auth_gh.upstream_redirect_uri == f"{BASE_URL}/oauth/github/callback"
    srv_gh = MCPServer(name="gh", **auth_gh.server_kwargs())

    @srv_gh.tool()
    def who() -> str:
        return f"{current_identity().provider}:{current_identity().subject}"

    with OAuthTestClient(
        auth_gh.build_http_app(srv_gh, host="0.0.0.0"), base_url=BASE_URL, provider_name="github"
    ) as client:
        client.authenticate()
        assert client.call_tool("who")["content"][0]["text"] == "github:98765"

    # S6(b): OIDCIdentityProvider with Entra ID (omitted email_verified) rejected by AllowEmails, allowed by oid+tid.
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk.update({"kid": "k1", "use": "sig", "alg": "RS256"})
    issuer = "https://login.microsoftonline.com/tenant-1/v2.0"
    now = 1_700_000_000

    def make_entra_provider(claims: dict[str, Any]) -> OIDCIdentityProvider:
        id_tok = jwt.encode(claims, priv, algorithm="RS256", headers={"kid": "k1"})

        def h(req: httpx.Request) -> httpx.Response:
            u = str(req.url)
            if u.endswith("openid-configuration"):
                return httpx.Response(
                    200,
                    json={
                        "issuer": issuer,
                        "authorization_endpoint": f"{issuer}/authorize",
                        "token_endpoint": f"{issuer}/token",
                        "jwks_uri": f"{issuer}/jwks",
                    },
                )
            if u.endswith("/jwks"):
                return httpx.Response(200, json={"keys": [jwk]})
            return httpx.Response(200, json={"id_token": id_tok})

        return OIDCIdentityProvider(
            issuer_url=issuer,
            client_id="entra-cid",
            client_secret="entra-csec",
            transport=httpx.MockTransport(h),
            clock=lambda: float(now),
        )

    entra_idp = make_entra_provider(
        {
            "iss": issuer,
            "sub": "entra-sub-1",
            "aud": "entra-cid",
            "exp": now + 600,
            "iat": now,
            "nonce": "n1",
            "email": "a@corp.com",
            "oid": "oid-1",
            "tid": "tenant-1",
        }
    )
    entra_ident = await entra_idp.exchange_code(
        code="c", redirect_uri="https://app.example.com/oauth/oidc/callback", nonce="n1"
    )
    assert entra_ident.email_verified is False
    # AllowEmails(require_verified_email=True) rejects Entra ID when email_verified is omitted.
    assert (await AllowEmails(["a@corp.com"]).check_sign_in(entra_ident)).allowed is False
    # AllowDomains with verified Okta/Auth0 claim works; Entra works via oid+tid CallablePolicy.
    entra_policy = CallablePolicy(lambda i: i.claims.get("tid") == "tenant-1" and i.claims.get("oid") == "oid-1")
    assert (await entra_policy.check_sign_in(entra_ident)).allowed is True
    okta_ident = Identity(provider="oidc", subject="okta-1", email="a@corp.com", email_verified=True)
    assert (await AllowDomains(["corp.com"], require_matching_hd=False).check_sign_in(okta_ident)).allowed is True
