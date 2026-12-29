"""Tests for single-source redirect presets, strict URI parsing, and CIMD SSRF/DNS-pinning defense."""

from __future__ import annotations

import gzip
import json
import logging

import anyio
import httpx
import pytest
from mcp.shared.auth import InvalidRedirectUriError
from pydantic import AnyUrl, TypeAdapter

from altissimo.mcp_auth import (
    CHATGPT,
    CLAUDE,
    DEFAULT_REDIRECT_PRESETS,
    LOOPBACK,
)
from altissimo.mcp_auth.cimd import CIMDClientInformation, CIMDMetadataFetcher, validate_cimd_client_id
from altissimo.mcp_auth.presets import (
    RedirectPolicy,
    is_allowed_redirect_uri,
    is_loopback_http_uri,
    validate_redirect_prefix,
    validate_redirect_uri_structure,
)

_ANY_URL = TypeAdapter(AnyUrl)


def test_presets_composition_and_defaults():
    assert "https://claude.ai/api/mcp/auth_callback" in DEFAULT_REDIRECT_PRESETS.exact_uris
    assert "https://claude.com/api/mcp/auth_callback" in DEFAULT_REDIRECT_PRESETS.exact_uris
    assert "https://chatgpt.com/connector_platform_oauth_redirect" in DEFAULT_REDIRECT_PRESETS.exact_uris
    assert "https://chatgpt.com/connector/oauth/" in DEFAULT_REDIRECT_PRESETS.prefixes
    assert "https://antigravity.google/oauth-callback" in DEFAULT_REDIRECT_PRESETS.exact_uris
    assert "https://antigravity.google.com/oauth/callback" in DEFAULT_REDIRECT_PRESETS.exact_uris
    assert DEFAULT_REDIRECT_PRESETS.allow_loopback is True

    # Unverified web IDE callbacks are excluded from built-in presets; explicit opt-in works via allowed_redirect_uris.
    assert not is_allowed_redirect_uri("https://vscode.dev/redirect")
    assert not is_allowed_redirect_uri("https://www.cursor.com/agents/mcp/oauth/callback")
    explicit_policy = RedirectPolicy(allowed_redirect_uris=["https://vscode.dev/redirect"])
    assert explicit_policy.is_allowed("https://vscode.dev/redirect")

    # Shared relay is excluded by default, permitted only as exact URI.
    relay_uri = "https://oauth-redirect.googleusercontent.com/r/user-123"
    assert not is_allowed_redirect_uri(relay_uri)
    assert is_allowed_redirect_uri(relay_uri, allowed_uris=[relay_uri])
    assert not is_allowed_redirect_uri(
        "https://oauth-redirect.googleusercontent.com/r/other-user",
        allowed_uris=[relay_uri],
    )

    # Composing custom subset works.
    claude_only = RedirectPolicy(presets=CLAUDE | LOOPBACK)
    assert claude_only.is_allowed("https://claude.ai/api/mcp/auth_callback")
    assert claude_only.is_allowed("http://127.0.0.1:4321/cb")
    assert claude_only.is_allowed("http://[::1]:4321/cb")
    assert not claude_only.is_allowed("https://chatgpt.com/connector_platform_oauth_redirect")


def test_redirect_policy_allowed_origins_excludes_custom_redirects_and_prefixes():
    relay_uri = "https://oauth-redirect.googleusercontent.com/r/user-123"
    policy = RedirectPolicy(
        allowed_redirect_uris=[relay_uri],
        extra_redirect_prefixes=["https://relay.example.com/r/"],
    )
    assert policy.is_allowed(relay_uri)
    assert policy.is_allowed("https://relay.example.com/r/abc")
    assert policy.allowed_origins == DEFAULT_REDIRECT_PRESETS.origins
    assert "https://oauth-redirect.googleusercontent.com" not in policy.allowed_origins
    assert "https://relay.example.com" not in policy.allowed_origins


@pytest.mark.parametrize(
    "bad_uri",
    [
        "https://claude.ai/api/mcp/auth_callback#frag",
        "https://user:pass@claude.ai/api/mcp/auth_callback",
        "https://chatgpt.com/connector/oauth/../evil",
        "https://chatgpt.com/connector/oauth/%2e%2e/evil",
        "https://chatgpt.com/connector/oauth/%252e%252e/evil",
        "https://chatgpt.com/connector/oauth/a\\b",
        "https://chatgpt.com/connector/oauth/%5c/evil",
        "https://claude.ai:99999/api/mcp/auth_callback",
        "https://claude.ai:abc/api/mcp/auth_callback",
        "http://127.0.0.1:99999/cb",
        "http://evil.example.com/cb",
        "cursor://anysphere.cursor/callback",
        "vscode://vscode.mcp/callback",
        "javascript:alert(1)",
    ],
)
def test_strict_redirect_parsing_rejects_unsafe_uris(bad_uri: str):
    assert not is_allowed_redirect_uri(bad_uri)
    # Even a permissive custom predicate cannot override structural safety checks!
    permissive = RedirectPolicy(presets=CHATGPT, predicate=lambda _u: True)
    assert not permissive.is_allowed(bad_uri)
    with pytest.raises(ValueError, match="Invalid redirect URI"):
        validate_redirect_uri_structure(bad_uri)


def test_loopback_hosts_and_prefix_boundary_matching():
    assert is_loopback_http_uri("http://localhost:8080/callback")
    assert is_loopback_http_uri("http://127.0.0.1:8080/callback")
    assert is_loopback_http_uri("http://[::1]:8080/callback")
    assert not is_loopback_http_uri("https://localhost:8080/callback")
    assert not is_loopback_http_uri("http://127.0.0.2:8080/callback")

    # Path boundary matching: /connector/oauth does NOT match /connector/oauth2.
    assert is_allowed_redirect_uri(
        "https://example.com/oauth/cb",
        extra_prefixes=["https://example.com/oauth"],
    )
    assert not is_allowed_redirect_uri(
        "https://example.com/oauth2/cb",
        extra_prefixes=["https://example.com/oauth"],
    )
    with pytest.raises(ValueError, match="query strings"):
        validate_redirect_prefix("https://example.com/oauth?x=1")


@pytest.mark.parametrize(
    ("bad_id", "expected_reason"),
    [
        ("http://claude.ai/client.json", "https_required"),
        ("https://claude.ai/client.json#frag", "fragment_not_allowed"),
        ("https://user@claude.ai/client.json", "userinfo_not_allowed"),
        ("https://claude.ai:8443/client.json", "non_default_port_or_ip_literal"),
        ("https://127.0.0.1/client.json", "ip_literal_not_allowed"),
        ("https://[::1]/client.json", "non_default_port_or_ip_literal"),
        ("https://claude.ai/", "invalid_path"),
        ("https://claude.ai", "invalid_path"),
        ("https://claude.ai/a/../b.json", "invalid_path"),
        ("https://claude.ai/" + "a" * 520, "url_too_long"),
    ],
)
def test_validate_cimd_client_id_rules(bad_id: str, expected_reason: str):
    with pytest.raises(ValueError, match=expected_reason):
        validate_cimd_client_id(bad_id)


async def test_cimd_ssrf_guards_dns_pinning_and_recursion_error(caplog):
    seen_requests: list[httpx.Request] = []
    client_id = "https://client.example.com/oauth/metadata.json"

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json", "Cache-Control": "max-age=120"},
            json={
                "client_id": client_id,
                "client_name": "Example CIMD Client",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "grant_types": ["authorization_code", "refresh_token", "client_credentials"],
                "response_types": ["code", "id_token"],
            },
        )

    # 1. Global IP succeeds and pins request directly to IP with Host + sni_hostname.
    fetcher = CIMDMetadataFetcher(
        resolver=lambda _host: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
    )
    doc = await fetcher.fetch(client_id)
    assert doc is not None
    assert doc.host == "client.example.com"
    assert doc.grant_types == ("authorization_code", "refresh_token")
    assert doc.response_types == ("code",)
    assert len(seen_requests) == 1
    assert str(seen_requests[0].url) == "https://93.184.216.34/oauth/metadata.json"
    assert seen_requests[0].headers["host"] == "client.example.com"
    assert seen_requests[0].extensions.get("sni_hostname") == "client.example.com"

    # 2. Private / metadata / loopback / IPv4-mapped / mixed IPs are rejected before HTTP fetch.
    for bad_ips in [
        ["127.0.0.1"],
        ["10.0.0.1"],
        ["169.254.169.254"],
        ["::1"],
        ["fe80::1"],
        ["fc00::1"],
        ["::ffff:169.254.169.254"],
        ["93.184.216.34", "10.0.0.5"],
    ]:
        calls = 0

        def should_not_fetch(_req: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200)

        f = CIMDMetadataFetcher(resolver=lambda _h, ips=bad_ips: ips, transport=httpx.MockTransport(should_not_fetch))
        assert await f.fetch(client_id) is None
        assert calls == 0

    # 3. Deeply nested JSON triggering RecursionError is safely rejected without logging body.
    deep_json = ("[" * 2000) + ("]" * 2000)

    def deep_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "application/json"}, content=deep_json.encode("utf-8"))

    deep_fetcher = CIMDMetadataFetcher(
        resolver=lambda _h: ["93.184.216.34"],
        transport=httpx.MockTransport(deep_handler),
    )
    with caplog.at_level(logging.WARNING, logger="altissimo.mcp_auth"):
        assert await deep_fetcher.fetch(client_id) is None
    assert "[[[[" not in caplog.text


async def test_cimd_document_validation_fetch_limits_and_caching():
    client_id = "https://client.example.com/meta.json"

    async def fetch_with(resp: httpx.Response) -> object:
        f = CIMDMetadataFetcher(
            resolver=lambda _h: ["93.184.216.34"],
            transport=httpx.MockTransport(lambda _r: resp),
        )
        return await f.fetch(client_id)

    # Redirect, non-200, non-JSON, oversized body all rejected.
    assert await fetch_with(httpx.Response(302, headers={"Location": "https://other.example/m.json"})) is None
    assert await fetch_with(httpx.Response(404)) is None
    assert await fetch_with(httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html>")) is None
    assert (
        await fetch_with(httpx.Response(200, headers={"Content-Type": "application/json"}, content=b"x" * (65 * 1024)))
        is None
    )

    # Confidential-only private_key_jwt / jwks_uri are rejected in 0.1.0, while a client that
    # explicitly declares "none" in token_endpoint_auth_methods_supported (e.g. ChatGPT) is accepted as public.
    base_doc = {
        "client_id": client_id,
        "client_name": "Client",
        "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
    }
    for bad_doc in [
        {**base_doc, "token_endpoint_auth_method": "private_key_jwt"},
        {
            **base_doc,
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_methods_supported": ["private_key_jwt"],
        },
        {**base_doc, "token_endpoint_auth_method": "client_secret_post"},
        {**base_doc, "jwks_uri": "https://client.example.com/jwks.json"},
        {**base_doc, "grant_types": ["client_credentials"]},
        {**base_doc, "response_types": ["token"]},
        {**base_doc, "client_id": "https://other.example.com/meta.json"},
    ]:
        assert (
            await fetch_with(
                httpx.Response(200, headers={"Content-Type": "application/json"}, content=json.dumps(bad_doc).encode())
            )
            is None
        )

    chatgpt_doc = {
        "client_id": client_id,
        "client_name": "ChatGPT",
        "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
        "response_types": ["code"],
        "jwks_uri": "https://chatgpt.com/oauth/jwks.json",
    }
    accepted_chatgpt = await fetch_with(
        httpx.Response(200, headers={"Content-Type": "application/json"}, content=json.dumps(chatgpt_doc).encode())
    )
    assert accepted_chatgpt is not None

    # Cache TTL clamping and negative caching.
    now = [1000.0]
    calls = [0]

    def counting_handler(_req: httpx.Request) -> httpx.Response:
        calls[0] += 1
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json", "Cache-Control": "max-age=5"},
            json=base_doc,
        )

    cached_fetcher = CIMDMetadataFetcher(
        allowed_hosts=frozenset({"client.example.com"}),
        resolver=lambda _h: ["93.184.216.34"],
        transport=httpx.MockTransport(counting_handler),
        clock=lambda: now[0],
        max_cache_entries=2,
    )
    assert await cached_fetcher.fetch(client_id) is not None
    assert calls[0] == 1
    now[0] += 30  # Clamped to min 60s even though max-age=5!
    assert await cached_fetcher.fetch(client_id) is not None
    assert calls[0] == 1
    now[0] += 35  # Past 60s -> refetches.
    assert await cached_fetcher.fetch(client_id) is not None
    assert calls[0] == 2
    # Host not in allowed_hosts rejected without fetch.
    assert await cached_fetcher.fetch("https://blocked.example.com/meta.json") is None
    assert calls[0] == 2


def test_cimd_literal_loopback_host_matching():
    """REQ-PROTO-03: localhost, 127.0.0.1, and [::1] are NOT interchangeable."""
    client = CIMDClientInformation.model_validate(
        {
            "client_id": "https://cli.example.com/meta.json",
            "redirect_uris": ["http://127.0.0.1/callback", "http://[::1]/v6cb"],
            "token_endpoint_auth_method": "none",
            "client_name": "CLI",
        }
    )
    # Dynamic ports match same literal host.
    assert str(client.validate_redirect_uri(_ANY_URL.validate_python("http://127.0.0.1:54321/callback"))) == (
        "http://127.0.0.1:54321/callback"
    )
    assert str(client.validate_redirect_uri(_ANY_URL.validate_python("http://[::1]:54321/v6cb"))) == (
        "http://[::1]:54321/v6cb"
    )
    # Cross-host loopback mismatch is rejected.
    with pytest.raises(InvalidRedirectUriError):
        client.validate_redirect_uri(_ANY_URL.validate_python("http://localhost:54321/callback"))
    with pytest.raises(InvalidRedirectUriError):
        client.validate_redirect_uri(_ANY_URL.validate_python("http://[::1]:54321/callback"))
    with pytest.raises(InvalidRedirectUriError):
        client.validate_redirect_uri(_ANY_URL.validate_python("http://127.0.0.1:54321/v6cb"))


async def test_cimd_rejects_gzip_bomb_and_sends_identity_encoding():
    """#12: CIMD requests identity encoding, rejects compressed bodies, and reads raw wire bytes."""
    seen_accept_encoding: list[str] = []
    bomb = gzip.compress(b" " * (2 * 1024 * 1024))

    def handler(request: httpx.Request) -> httpx.Response:
        seen_accept_encoding.append(request.headers.get("accept-encoding", ""))
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
            content=bomb,
        )

    fetcher = CIMDMetadataFetcher(
        resolver=lambda _h: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
    )
    doc = await fetcher.fetch("https://attacker.example/bomb.json")
    assert doc is None
    assert seen_accept_encoding == ["identity"]


async def test_cimd_coalesces_concurrent_inflight_fetches_and_bounds_concurrency():
    """#12: identical concurrent CIMD fetches coalesce into one HTTP request and total concurrency is bounded."""
    gate = anyio.Event()
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        await gate.wait()
        return httpx.Response(
            200,
            json={
                "client_id": "https://claude.ai/oauth/meta.json",
                "client_name": "Claude",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "token_endpoint_auth_method": "none",
            },
        )

    fetcher = CIMDMetadataFetcher(
        resolver=lambda _h: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
        max_concurrent_fetches=2,
    )
    results: list[object] = []

    async def worker() -> None:
        results.append(await fetcher.fetch("https://claude.ai/oauth/meta.json"))

    async def release() -> None:
        await anyio.sleep(0.01)
        gate.set()

    async with anyio.create_task_group() as tg:
        for _ in range(5):
            tg.start_soon(worker)
        tg.start_soon(release)

    assert calls == 1
    assert len(results) == 5
    assert all(r is not None for r in results)
