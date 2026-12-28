"""Focused regression tests for policy semantics (#20) and testing kit (#21)."""

from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async
from mcp.server.mcpserver import MCPServer

from altissimo.mcp_auth import (
    AllowAll,
    AllowEmails,
    CallablePolicy,
    Identity,
    InMemoryRefreshTokenStore,
    MCPAuth,
    PolicyDecision,
    PolicyUnavailableError,
    current_identity,
)
from altissimo.mcp_auth import testing as testing_mod
from altissimo.mcp_auth.testing import (
    FakeIdentityProvider,
    OAuthTestClient,
    assert_refresh_store_contract,
)

KEY = "policy-testing-key-at-least-32-bytes-long!"
BASE_URL = "https://mcp.example.com"


async def test_sync_runner_accepts_bare_asgiref_sync_to_async():
    """#20: passing bare asgiref.sync.sync_to_async works for synchronous CallablePolicy."""
    called = [False]

    def check(ident: Identity) -> PolicyDecision:
        called[0] = True
        return PolicyDecision(allowed=ident.email == "alice@example.com")

    auth = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=FakeIdentityProvider(
            identity=Identity(provider="fake", subject="u1", email="alice@example.com", email_verified=True)
        ),
        policy=CallablePolicy(check),
        refresh_store=InMemoryRefreshTokenStore(),
        sync_runner=sync_to_async,
    )
    server = MCPServer(name="demo", **auth.server_kwargs())

    @server.tool()
    def ping() -> str:
        return current_identity().subject

    app = auth.build_http_app(server)
    with OAuthTestClient(app, auth=auth) as client:
        client.authenticate()
        assert client.call_tool("ping")["content"][0]["text"] == "u1"
    assert called[0] is True


async def test_anyof_ignores_skipped_callable_hooks_and_falls_back_past_outage():
    """#20: skipped CallablePolicy hooks abstain in AnyOf, and break-glass branch survives DB outage."""
    owner = Identity(provider="google", subject="sub-owner", email="owner@example.com", email_verified=True)
    outsider = Identity(provider="google", subject="sub-other", email="other@example.com", email_verified=True)

    # Skipped on_refresh=None must NOT allow outsider when combined with AllowEmails([owner]).
    policy_skip = AllowEmails(["owner@example.com"]) | CallablePolicy(lambda _i: False, on_refresh=None)
    assert (await policy_skip.check_refresh(owner)).allowed is True
    assert (await policy_skip.check_refresh(outsider)).allowed is False

    # If every branch abstains, AnyOf stays neutral (allowed=True).
    both_skip = CallablePolicy(lambda _i: False, on_access=None) | CallablePolicy(lambda _i: False, on_access=None)
    assert (await both_skip.check_access(outsider)).allowed is True

    # Outage in DB branch must still let break-glass AllowEmails([owner]) succeed, while failing closed for outsider.
    def failing_db(_i: Identity) -> PolicyDecision:
        raise PolicyUnavailableError("db down")

    break_glass = CallablePolicy(failing_db, on_access=failing_db) | AllowEmails(["owner@example.com"])
    assert (await break_glass.check_sign_in(owner)).allowed is True
    assert (await break_glass.check_access(owner)).allowed is True
    with pytest.raises(PolicyUnavailableError):
        await break_glass.check_sign_in(outsider)
    with pytest.raises(PolicyUnavailableError):
        await break_glass.check_access(outsider)


def test_check_access_policy_outage_returns_503_instead_of_401():
    """#20: PolicyUnavailableError during check_access returns 503 rather than triggering a 401 re-auth loop."""
    outage = [False]

    def access_check(_i: Identity) -> PolicyDecision:
        if outage[0]:
            raise PolicyUnavailableError("policy backend down")
        return PolicyDecision(allowed=True)

    auth = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=FakeIdentityProvider(),
        policy=CallablePolicy(lambda _i: True, on_access=access_check),
        refresh_store=InMemoryRefreshTokenStore(),
    )
    server = MCPServer(name="demo", **auth.server_kwargs())

    @server.tool()
    def ping() -> str:
        return "pong"

    app = auth.build_http_app(server)
    with OAuthTestClient(app, auth=auth) as client:
        tokens = client.authenticate()
        assert client.call_tool("ping")["content"][0]["text"] == "pong"

        outage[0] = True
        resp = client.http.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            headers={
                "Authorization": f"Bearer {tokens['access_token']}",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            },
        )
        assert resp.status_code == 503
        assert resp.json()["error"] == "temporarily_unavailable"


def test_testing_kit_all_exports_auth_auto_config_and_stateful_session_ownership():
    """#21: testing.__all__ is explicit, OAuthTestClient reads MCPAuth config, and stateful sessions enforce owner."""
    assert "OAuthTestClient" in testing_mod.__all__
    assert "assert_refresh_store_contract" in testing_mod.__all__

    user_a = Identity(provider="idp", subject="sub-a", email="a@example.com", email_verified=True)
    user_b = Identity(provider="idp", subject="sub-b", email="b@example.com", email_verified=True)
    fake = FakeIdentityProvider(name="idp", identities_by_code={"code-a": user_a, "code-b": user_b})

    auth = MCPAuth(
        base_url=BASE_URL,
        signing_keys=KEY,
        identity_provider=fake,
        policy=AllowAll(),
        refresh_store=InMemoryRefreshTokenStore(),
        mcp_path="/custom-mcp",
    )
    server = MCPServer(name="stateful-demo", **auth.server_kwargs())

    @server.tool()
    def whoami() -> str:
        return current_identity().subject

    app = auth.build_http_app(server, stateless_http=False)
    with OAuthTestClient(app, auth=auth) as client:
        assert client.base_url == BASE_URL
        assert client.mcp_path == "/custom-mcp"
        assert client.provider_name == "idp"

        tokens_a = client.authenticate(upstream_code="code-a")
        result_a = client.call_tool("whoami")
        assert result_a["content"][0]["text"] == "sub-a"
        assert client.session_id is not None
        session_a = client.session_id

        client.http.cookies.clear()
        tokens_b = client.authenticate(upstream_code="code-b")
        # User B attempting to hijack User A's stateful MCP session must be rejected (403/404).
        hijack = client.http.post(
            "/custom-mcp",
            json={"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}},
            headers={
                "Authorization": f"Bearer {tokens_b['access_token']}",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
                "Mcp-Session-Id": session_a,
            },
        )
        assert hijack.status_code in (403, 404)
        # User A can still call their own session.
        assert (
            client.call_tool("whoami", access_token=tokens_a["access_token"], session_id=session_a)["content"][0][
                "text"
            ]
            == "sub-a"
        )


async def test_contract_suite_raises_descriptive_assertion_even_with_noop_revoke():
    """#21: contract suite raises explicit AssertionError with clause message (works even under python -O)."""

    class _NoopRevokeStore(InMemoryRefreshTokenStore):
        async def revoke_family(self, *, family_id: str) -> None:
            return None

    with pytest.raises(AssertionError, match="revoked family"):
        await assert_refresh_store_contract(
            lambda clock, grace: _NoopRevokeStore(clock=clock, reuse_grace_seconds=grace)
        )
