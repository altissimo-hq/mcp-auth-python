"""Focused regression tests for ASGI lifespan forwarding (#18) and security hardening (#19)."""

from __future__ import annotations

import base64
from contextlib import asynccontextmanager
from typing import Any

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from altissimo.mcp_auth import (
    FirestoreRefreshTokenStore,
    wrap_asgi,
)
from altissimo.mcp_auth.cimd import CIMDMetadataFetcher
from altissimo.mcp_auth.http import OAuthCompatMiddleware, _append_iss_to_redirect
from altissimo.mcp_auth.presets import RedirectPolicy


def test_wrap_asgi_runs_both_mcp_and_fallback_lifespans_in_order():
    """#18: wrap_asgi starts MCP then fallback, and stops fallback then MCP."""
    events: list[str] = []

    @asynccontextmanager
    async def mcp_lifespan(_app: Starlette):
        events.append("mcp startup")
        yield
        events.append("mcp shutdown")

    @asynccontextmanager
    async def fallback_lifespan(_app: Starlette):
        events.append("fallback startup")
        yield
        events.append("fallback shutdown")

    mcp_app = Starlette(
        routes=[Route("/mcp", lambda _r: JSONResponse({"from": "mcp"}))],
        lifespan=mcp_lifespan,
    )
    fallback_app = Starlette(
        routes=[Route("/app", lambda _r: JSONResponse({"from": "fallback"}))],
        lifespan=fallback_lifespan,
    )

    combined = wrap_asgi(fallback_app, mcp_app)
    with TestClient(combined) as client:
        assert client.get("/mcp").json() == {"from": "mcp"}
        assert client.get("/app").json() == {"from": "fallback"}

    assert events == ["mcp startup", "fallback startup", "fallback shutdown", "mcp shutdown"]


def test_wrap_asgi_tolerates_lifespanless_fallback_app():
    """#18: fallback apps without ASGI lifespan support (like Django) still allow startup."""
    events: list[str] = []

    @asynccontextmanager
    async def mcp_lifespan(_app: Starlette):
        events.append("mcp startup")
        yield
        events.append("mcp shutdown")

    mcp_app = Starlette(
        routes=[Route("/mcp", lambda _r: JSONResponse({"from": "mcp"}))],
        lifespan=mcp_lifespan,
    )

    async def django_like_fallback(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            raise NotImplementedError("Django ASGIHandler does not support lifespan")
        resp = JSONResponse({"from": "django"})
        await resp(scope, receive, send)

    combined = wrap_asgi(django_like_fallback, mcp_app)
    with TestClient(combined) as client:
        assert client.get("/mcp").json() == {"from": "mcp"}
        assert client.get("/other").json() == {"from": "django"}

    assert events == ["mcp startup", "mcp shutdown"]


def test_redirect_policy_rejects_semicolon_path_params():
    """#19: urlsplit preserves ;params so allowlist matching cannot be bypassed."""
    policy = RedirectPolicy()
    assert policy.is_allowed("https://claude.ai/api/mcp/auth_callback") is True
    assert policy.is_allowed("https://claude.ai/api/mcp/auth_callback;evil") is False
    assert policy.is_allowed("https://chatgpt.com/connector_platform_oauth_redirect;foo=bar") is False


async def test_cimd_blocks_deprecated_ipv6_site_local():
    """#19: fec0::/10 site-local IPv6 addresses are blocked by SSRF filter."""
    fetcher = CIMDMetadataFetcher(
        resolver=lambda _h: ["fec0::1"],
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})),
    )
    assert await fetcher.fetch("https://site-local.example/meta.json") is None


async def test_cimd_falls_back_across_ips_does_not_cache_transient_errors_and_uses_lru():
    """#19: CIMD retries alternate IPs, skips 60s negative caching on transport errors, and evicts LRU."""
    attempts: list[str] = []
    fail_first_dns = [True]

    def resolver(host: str) -> list[str]:
        if host == "flaky.example" and fail_first_dns[0]:
            fail_first_dns[0] = False
            raise OSError("temporary DNS outage")
        if host == "multi-ip.example":
            return ["93.184.216.34", "93.184.216.35"]
        return ["93.184.216.34"]

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(str(request.url))
        if request.url.host == "93.184.216.34" and request.headers.get("host") == "multi-ip.example":
            raise httpx.ConnectError("first IP unreachable")
        host = request.headers["host"]
        return httpx.Response(
            200,
            json={
                "client_id": f"https://{host}{request.url.path}",
                "client_name": host,
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "token_endpoint_auth_method": "none",
            },
        )

    now = [1000.0]
    fetcher = CIMDMetadataFetcher(
        resolver=resolver,
        transport=httpx.MockTransport(handler),
        clock=lambda: now[0],
        max_cache_entries=2,
    )

    # Transient DNS failure is not negative-cached; immediate retry succeeds.
    assert await fetcher.fetch("https://flaky.example/a.json") is None
    assert await fetcher.fetch("https://flaky.example/a.json") is not None

    # First IP connect error falls back to second validated IP.
    multi = await fetcher.fetch("https://multi-ip.example/b.json")
    assert multi is not None
    assert "https://93.184.216.34/b.json" in attempts
    assert "https://93.184.216.35/b.json" in attempts

    # Touch a.json to make it MRU; inserting c.json should evict b.json (LRU), NOT a.json!
    calls_before = len(attempts)
    assert await fetcher.fetch("https://flaky.example/a.json") is not None
    assert len(attempts) == calls_before

    assert await fetcher.fetch("https://third.example/c.json") is not None
    calls_after_c = len(attempts)
    assert await fetcher.fetch("https://flaky.example/a.json") is not None
    assert len(attempts) == calls_after_c  # a.json stayed in cache (true LRU)


def test_iss_redirect_preserves_raw_state_encoding():
    """#19: _append_iss_to_redirect appends iss without re-encoding %20 in state as '+'."""
    loc = "https://claude.ai/api/mcp/auth_callback?code=abc&state=hello%20world"
    updated = _append_iss_to_redirect(loc, issuer="https://mcp.example.com")
    assert "state=hello%20world" in updated
    assert "iss=https%3A%2F%2Fmcp.example.com" in updated


async def test_replay_receive_forwards_disconnect_and_basic_auth_is_case_insensitive():
    """#19: replay_receive delegates after first chunk and Basic auth scheme matches case-insensitively."""
    seen_headers: list[str] = []
    disconnect_seen = [False]

    class _FakeClient:
        token_endpoint_auth_method = "client_secret_basic"

    class _FakeProvider:
        async def get_client(self, _cid: str) -> Any:
            return _FakeClient()

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        req = Request(scope, receive)
        _ = await req.body()
        seen_headers.append(req.headers.get("authorization", ""))
        next_msg = await receive()
        disconnect_seen[0] = next_msg["type"] == "http.disconnect"
        resp = JSONResponse({"ok": True})
        await resp(scope, receive, send)

    mw = OAuthCompatMiddleware(inner, _FakeProvider())
    raw_token = base64.b64encode(b"cid:sec").decode("ascii")
    incoming = [
        {"type": "http.request", "body": b"grant_type=client_credentials", "more_body": False},
        {"type": "http.disconnect"},
    ]
    idx = [0]

    async def fake_receive() -> dict[str, Any]:
        msg = incoming[idx[0]]
        idx[0] += 1
        return msg

    sent: list[dict[str, Any]] = []

    async def fake_send(msg: Any) -> None:
        sent.append(dict(msg))

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/token",
        "query_string": b"",
        "headers": [
            (b"authorization", f"basic {raw_token}".encode("ascii")),
            (b"content-type", b"application/x-www-form-urlencoded"),
        ],
    }
    await mw(scope, fake_receive, fake_send)
    assert sent[0]["status"] == 200
    assert seen_headers == [f"Basic {raw_token}"]
    assert disconnect_seen[0] is True


async def test_firestore_rolls_back_and_retries_on_503_and_network_error():
    """#19: Firestore rotate_family rolls back open tx on 503/network error and retries."""
    rollbacks: list[str] = []
    commit_calls = [0]
    tx_counter = [0]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith(":beginTransaction"):
            tx_counter[0] += 1
            return httpx.Response(200, json={"transaction": f"tx-{tx_counter[0]}"})
        if path.endswith(":rollback"):
            rollbacks.append(request.content.decode())
            return httpx.Response(200, json={})
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "fields": {
                        "client_id": {"stringValue": "cid"},
                        "current_jti": {"stringValue": "j1"},
                        "revoked": {"booleanValue": False},
                        "expires_at": {"integerValue": "2000000000"},
                    }
                },
            )
        if path.endswith(":commit"):
            commit_calls[0] += 1
            if commit_calls[0] == 1:
                return httpx.Response(503, text="unavailable")
            if commit_calls[0] == 2:
                raise httpx.ConnectError("transient drop")
            return httpx.Response(200, json={})
        return httpx.Response(404)

    store = FirestoreRefreshTokenStore(
        project_id="proj",
        token_provider=lambda: "tok",
        transport=httpx.MockTransport(handler),
        clock=lambda: 1_700_000_000.0,
        max_tx_retries=4,
    )
    res = await store.rotate_family(
        family_id="fam_12345678",
        client_id="cid",
        presented_jti="j1",
        new_jti="j2",
        expires_at=2_000_000_000,
    )
    assert res.outcome == "ok"
    assert res.active_jti == "j2"
    assert commit_calls[0] == 3
    assert len(rollbacks) == 2
