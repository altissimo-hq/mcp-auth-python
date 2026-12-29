"""Tests for configuration, from_env, HKDF key rotation, SDK metadata guard, and anti-requirements."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any

import mcp.server.auth.routes as mcp_auth_routes
import mcp.server.auth.settings as mcp_auth_settings
import pytest
from mcp.server.mcpserver import MCPServer
from pydantic import AnyHttpUrl

import altissimo.mcp_auth as mcp_auth_pkg
from altissimo.mcp_auth import (
    ANTIGRAVITY,
    DEFAULT_REDIRECT_PRESETS,
    AllowAll,
    FirestoreRefreshTokenStore,
    GoogleIdentityProvider,
    InMemoryRefreshTokenStore,
    MCPAuth,
    StatelessRefreshTokenStore,
    StaticClient,
    email_log_id,
)
from altissimo.mcp_auth.crypto import MIN_SIGNING_KEY_BYTES, KeyRing, validate_signing_key
from altissimo.mcp_auth.testing import FakeIdentityProvider, OAuthTestClient

KEY_A = "a" * 40
KEY_B = "b" * 40
KEY_C = "c" * 40
BASE_HTTPS = "https://mcp.example.com"
BASE_LOOPBACK = "http://127.0.0.1:8000"


def test_mcp_sdk_raw_metadata_guard():
    """REQ-PKG-02: Catch if a future mcp 2.x release natively emits CIMD or RFC 9207 iss flags."""
    settings = mcp_auth_settings.AuthSettings.model_validate(
        {
            "issuer_url": BASE_HTTPS,
            "resource_server_url": f"{BASE_HTTPS}/mcp",
            "validate_token_resource": True,
            "client_registration_options": mcp_auth_settings.ClientRegistrationOptions(enabled=True),
            "revocation_options": mcp_auth_settings.RevocationOptions(enabled=True),
        }
    )
    raw = mcp_auth_routes.build_metadata(
        settings.issuer_url,
        None,
        settings.client_registration_options or mcp_auth_settings.ClientRegistrationOptions(),
        settings.revocation_options or mcp_auth_settings.RevocationOptions(),
    ).model_dump(exclude_none=True, mode="json")

    assert raw["issuer"] == BASE_HTTPS
    assert "none" in raw["token_endpoint_auth_methods_supported"]
    assert "client_secret_post" in raw["token_endpoint_auth_methods_supported"]
    assert "client_secret_basic" in raw["token_endpoint_auth_methods_supported"]
    # When a future mcp 2.x release populates these natively, clean up OAuthCompatMiddleware injection.
    assert "client_id_metadata_document_supported" not in raw
    assert "authorization_response_iss_parameter_supported" not in raw


def test_signing_key_validation_and_hkdf_separation():
    with pytest.raises(ValueError, match=r"secrets\.token_urlsafe"):
        validate_signing_key("short-key")
    with pytest.raises(ValueError, match="At least one signing key"):
        KeyRing([])

    ring = KeyRing([KEY_A, KEY_B])
    assert len(ring.entries) == 2
    assert ring.primary.raw_key == KEY_A
    # HKDF subkeys differ per artifact purpose.
    purposes = ("client", "client_secret", "consent", "signin_state", "code", "access", "refresh", "csrf", "log_hmac")
    subkeys = {ring.primary.subkey(p) for p in purposes}  # type: ignore[arg-type]
    assert len(subkeys) == len(purposes)

    # A JWT signed for 'access' cannot be decoded as 'refresh' or 'code'.
    tok = ring.encode_jwt({"sub": "u1"}, purpose="access", issuer=BASE_HTTPS, ttl_seconds=60)
    assert ring.decode_jwt(tok, purpose="access", issuer=BASE_HTTPS) is not None
    assert ring.decode_jwt(tok, purpose="refresh", issuer=BASE_HTTPS) is None
    assert ring.decode_jwt(tok, purpose="code", issuer=BASE_HTTPS) is None


def test_key_rotation_kid_bound_client_secret_and_dcr_revocation():
    """REQ-SEC-01: Rotating signing_keys preserves existing confidential DCR clients; removing key revokes them."""
    fake = FakeIdentityProvider()

    def build(keys: list[str], store: InMemoryRefreshTokenStore) -> Any:
        auth = MCPAuth(
            base_url=BASE_HTTPS,
            signing_keys=keys,
            identity_provider=fake,
            policy=AllowAll(),
            refresh_store=store,
        )
        server = MCPServer(name="rot", **auth.server_kwargs())

        @server.tool()
        def ping() -> str:
            return "pong"

        return auth.build_http_app(server, host="0.0.0.0")

    store = InMemoryRefreshTokenStore()

    # Step 1: Register confidential DCR client and sign in under KEY_A.
    app_v1 = build([KEY_A], store)
    with OAuthTestClient(app_v1, base_url=BASE_HTTPS) as client:
        reg = client.register(token_endpoint_auth_method="client_secret_post")
        client_id = reg["client_id"]
        client_secret = reg["client_secret"]
        tokens_v1 = client.authenticate(
            client_id=client_id,
            client_secret=client_secret,
            token_endpoint_auth_method="client_secret_post",
        )
        assert client.call_tool("ping")["content"][0]["text"] == "pong"

    # Step 2: Rotate to [KEY_B, KEY_A] (KEY_B signs new artifacts, KEY_A verifies old ones + client_secret).
    app_v2 = build([KEY_B, KEY_A], store)
    with OAuthTestClient(app_v2, base_url=BASE_HTTPS) as client:
        # Old access token still works.
        assert client.call_tool("ping", access_token=tokens_v1["access_token"])["content"][0]["text"] == "pong"
        # Confidential DCR client's client_secret (bound to KEY_A's kid) still authenticates on /token refresh!
        tokens_v2 = client.refresh(
            refresh_token=tokens_v1["refresh_token"],
            client_id=client_id,
            client_secret=client_secret,
        )
        assert client.call_tool("ping", access_token=tokens_v2["access_token"])["content"][0]["text"] == "pong"

    # Step 3: Remove KEY_A -> DCR client signed by KEY_A is immediately revoked!
    app_v3 = build([KEY_B], store)
    with OAuthTestClient(app_v3, base_url=BASE_HTTPS) as client:
        resp = client.http.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens_v2["refresh_token"],
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        assert resp.status_code == 401
        assert resp.json()["error"] == "invalid_client"


def test_email_log_id_consistency():
    auth = MCPAuth(
        base_url=BASE_LOOPBACK,
        signing_keys=KEY_A,
        identity_provider=FakeIdentityProvider(),
        policy=AllowAll(),
    )
    assert email_log_id("  Alice@Example.COM ", KEY_A) == auth.email_log_id("alice@example.com")
    assert len(email_log_id("alice@example.com", KEY_A)) == 12
    assert email_log_id(None, KEY_A) == "<missing>"
    assert email_log_id("   ", KEY_A) == "<missing>"
    assert email_log_id("alice@example.com", KEY_A) != email_log_id("alice@example.com", KEY_B)


def test_base_url_rejects_path_prefix_and_non_loopback_http():
    fake = FakeIdentityProvider()
    with pytest.raises(ValueError, match="origin only"):
        MCPAuth(
            base_url="https://mcp.example.com/subpath",
            signing_keys=KEY_A,
            identity_provider=fake,
            policy=AllowAll(),
            refresh_store=InMemoryRefreshTokenStore(),
        )
    with pytest.raises(ValueError, match="https://"):
        MCPAuth(
            base_url="http://mcp.example.com",
            signing_keys=KEY_A,
            identity_provider=fake,
            policy=AllowAll(),
            refresh_store=InMemoryRefreshTokenStore(),
        )
    # Default ports and trailing slash normalize cleanly.
    auth = MCPAuth(
        base_url="HTTPS://MCP.Example.Com:443/",
        signing_keys=KEY_A,
        identity_provider=fake,
        policy=AllowAll(),
        refresh_store=InMemoryRefreshTokenStore(),
    )
    assert auth.base_url == "https://mcp.example.com"


def test_refresh_store_fail_fast_https_cloud_run_and_stateless_guard(caplog):
    fake = FakeIdentityProvider()

    # HTTPS without refresh_store fails fast naming firestore and stateless.
    with pytest.raises(ValueError, match=r"firestore.*stateless"):
        MCPAuth(base_url=BASE_HTTPS, signing_keys=KEY_A, identity_provider=fake, policy=AllowAll())

    # Loopback defaults to InMemoryRefreshTokenStore.
    loopback_auth = MCPAuth(base_url=BASE_LOOPBACK, signing_keys=KEY_A, identity_provider=fake, policy=AllowAll())
    assert isinstance(loopback_auth.refresh_store, InMemoryRefreshTokenStore)

    # StatelessRefreshTokenStore fails startup with public clients unless explicitly opted in.
    with pytest.raises(ValueError, match=r"OAuth 2\.1"):
        MCPAuth(
            base_url=BASE_HTTPS,
            signing_keys=KEY_A,
            identity_provider=fake,
            policy=AllowAll(),
            refresh_store=StatelessRefreshTokenStore(),
        )

    # Explicit opt-in succeeds and logs a startup warning.
    with caplog.at_level(logging.WARNING, logger="altissimo.mcp_auth"):
        stateless_auth = MCPAuth(
            base_url=BASE_HTTPS,
            signing_keys=KEY_A,
            identity_provider=fake,
            policy=AllowAll(),
            refresh_store=StatelessRefreshTokenStore(allow_stateless_public_refresh=True),
        )
    assert stateless_auth.is_stateless_refresh
    assert not stateless_auth.revocation_enabled
    assert any("4.3.1" in r.message for r in caplog.records)

    # StatelessRefreshTokenStore without allow_stateless_public_refresh succeeds when only confidential static clients.
    conf_only = MCPAuth(
        base_url=BASE_HTTPS,
        signing_keys=KEY_A,
        identity_provider=fake,
        policy=AllowAll(),
        cimd_enabled=False,
        dcr_enabled=False,
        static_clients=[
            StaticClient(
                client_id="conf-1",
                redirect_uris=["https://claude.ai/api/mcp/auth_callback"],
                token_endpoint_auth_method="client_secret_post",
                client_secret="s" * 32,
            )
        ],
        refresh_store=StatelessRefreshTokenStore(allow_stateless_public_refresh=False),
    )
    assert conf_only.is_stateless_refresh


def test_consent_screen_never_and_registration_mode_guards(caplog):
    fake = FakeIdentityProvider()
    store = InMemoryRefreshTokenStore()

    # All client registration methods disabled -> fail fast.
    with pytest.raises(ValueError, match="At least one client registration method"):
        MCPAuth(
            base_url=BASE_HTTPS,
            signing_keys=KEY_A,
            identity_provider=fake,
            policy=AllowAll(),
            refresh_store=store,
            cimd_enabled=False,
            dcr_enabled=False,
        )

    # consent_screen="never" with DCR/CIMD enabled requires explicit opt-in.
    with pytest.raises(ValueError, match="allow_unconsented_dynamic_clients"):
        MCPAuth(
            base_url=BASE_HTTPS,
            signing_keys=KEY_A,
            identity_provider=fake,
            policy=AllowAll(),
            refresh_store=store,
            consent_screen="never",
        )

    with caplog.at_level(logging.WARNING, logger="altissimo.mcp_auth"):
        MCPAuth(
            base_url=BASE_HTTPS,
            signing_keys=KEY_A,
            identity_provider=fake,
            policy=AllowAll(),
            refresh_store=store,
            consent_screen="never",
            allow_unconsented_dynamic_clients=True,
        )
    assert any("confused-deputy" in r.message for r in caplog.records)

    # consent_screen="never" works unconditionally with static_clients only.
    static_only = MCPAuth(
        base_url=BASE_HTTPS,
        signing_keys=KEY_A,
        identity_provider=fake,
        policy=AllowAll(),
        refresh_store=store,
        cimd_enabled=False,
        dcr_enabled=False,
        static_clients=[StaticClient(client_id="s1", redirect_uris=["https://claude.ai/api/mcp/auth_callback"])],
        consent_screen="never",
    )
    assert static_only.consent_screen == "never"


def test_ttl_bounds_validation():
    fake = FakeIdentityProvider()
    cases: list[dict[str, Any]] = [
        {"access_token_ttl": 59},
        {"access_token_ttl": 86401},
        {"refresh_token_ttl": 299},
        {"refresh_token_ttl": 7776001},
        {"refresh_grace_seconds": -1},
        {"refresh_grace_seconds": 301},
        {"max_session_days": 0},
    ]
    for kwargs in cases:
        with pytest.raises(ValueError, match=r"must be"):
            MCPAuth(
                base_url=BASE_LOOPBACK,
                signing_keys=KEY_A,
                identity_provider=fake,
                policy=AllowAll(),
                **kwargs,
            )


def test_from_env_canonical_schema_and_validations():
    base_env = {
        "MCP_BASE_URL": BASE_LOOPBACK,
        "MCP_SIGNING_KEY": KEY_A,
        "MCP_GOOGLE_CLIENT_ID": "gid",
        "MCP_GOOGLE_CLIENT_SECRET": "gsec",
        "MCP_ALLOWED_EMAILS": "owner@example.com",
    }

    # Loopback default works.
    auth = MCPAuth.from_env(env=base_env)
    assert auth.base_url == BASE_LOOPBACK
    assert auth.upstream_redirect_uri == f"{BASE_LOOPBACK}/oauth/google/callback"
    assert isinstance(auth.refresh_store, InMemoryRefreshTokenStore)

    # Missing required var names the variable.
    for missing in ("MCP_BASE_URL", "MCP_SIGNING_KEY", "MCP_GOOGLE_CLIENT_ID", "MCP_ALLOWED_EMAILS"):
        env = {k: v for k, v in base_env.items() if k != missing}
        with pytest.raises(ValueError, match=missing):
            MCPAuth.from_env(env=env)

    # SIGNING_KEY + SIGNING_KEYS mutually exclusive.
    with pytest.raises(ValueError, match="not both"):
        MCPAuth.from_env(env={**base_env, "MCP_SIGNING_KEYS": f"{KEY_A},{KEY_B}"})

    # SIGNING_KEYS comma-separated rotation list.
    rot = MCPAuth.from_env(
        env={k: v for k, v in base_env.items() if k != "MCP_SIGNING_KEY"} | {"MCP_SIGNING_KEYS": f"{KEY_B},{KEY_A}"}
    )
    assert len(rot.keyring.entries) == 2

    # GOOGLE_CLIENT_SECRET_JSON mutually exclusive with GOOGLE_CLIENT_ID/SECRET.
    client_json = '{"web": {"client_id": "json-id", "client_secret": "json-sec"}}'
    with pytest.raises(ValueError, match="mutually exclusive"):
        MCPAuth.from_env(env={**base_env, "MCP_GOOGLE_CLIENT_SECRET_JSON": client_json})

    json_env = {
        "MCP_BASE_URL": BASE_LOOPBACK,
        "MCP_SIGNING_KEY": KEY_A,
        "MCP_GOOGLE_CLIENT_SECRET_JSON": client_json,
        "MCP_ALLOWED_EMAILS": "owner@example.com",
    }
    json_auth = MCPAuth.from_env(env=json_env)
    assert json_auth.identity_provider.name == "google"

    # OIDC provider via env.
    oidc_env = {
        "APP_BASE_URL": BASE_LOOPBACK,
        "APP_SIGNING_KEY": KEY_A,
        "APP_IDENTITY_PROVIDER": "oidc",
        "APP_OIDC_ISSUER_URL": "https://idp.example.com",
        "APP_OIDC_CLIENT_ID": "oidc-id",
        "APP_OIDC_CLIENT_SECRET": "oidc-sec",
        "APP_ALLOWED_EMAILS": "owner@example.com",
        "APP_SCOPES": "myapp.read myapp.write",
        "APP_SERVER_NAME": "Custom Server",
    }
    oidc_auth = MCPAuth.from_env(prefix="APP_", env=oidc_env)
    assert oidc_auth.identity_provider.name == "oidc"
    assert oidc_auth.scopes == ("myapp.read", "myapp.write")
    assert oidc_auth.server_name == "Custom Server"

    # HTTPS without REFRESH_STORE fails fast naming firestore and stateless.
    https_env = {**base_env, "MCP_BASE_URL": BASE_HTTPS}
    with pytest.raises(ValueError, match=r"firestore.*stateless"):
        MCPAuth.from_env(env=https_env)

    # K_SERVICE with REFRESH_STORE=memory fails fast unless allow_ephemeral_refresh_store=True.
    cloud_run_env = {**https_env, "K_SERVICE": "demo-svc", "MCP_REFRESH_STORE": "memory"}
    with pytest.raises(ValueError, match="allow_ephemeral_refresh_store"):
        MCPAuth.from_env(env=cloud_run_env)
    ephemeral_ok = MCPAuth.from_env(env=cloud_run_env, allow_ephemeral_refresh_store=True)
    assert isinstance(ephemeral_ok.refresh_store, InMemoryRefreshTokenStore)

    # Firestore config with GOOGLE_CLOUD_PROJECT fallback and default collection.
    fs_env = {**https_env, "MCP_REFRESH_STORE": "firestore", "GOOGLE_CLOUD_PROJECT": "my-gcp-project"}
    fs_auth = MCPAuth.from_env(env=fs_env)
    assert isinstance(fs_auth.refresh_store, FirestoreRefreshTokenStore)
    assert fs_auth.refresh_store.project_id == "my-gcp-project"
    assert fs_auth.refresh_store.collection == "mcp_auth_refresh_families"

    # Custom default_firestore_collection override (S2).
    fs_custom = MCPAuth.from_env(env=fs_env, default_firestore_collection="custom_refresh_families")
    assert isinstance(fs_custom.refresh_store, FirestoreRefreshTokenStore)
    assert fs_custom.refresh_store.collection == "custom_refresh_families"

    # Newline- and comma-separated list env vars (e.g. Secret Manager multi-line values).
    multiline_env = {
        **base_env,
        "MCP_ALLOWED_EMAILS": "alice@example.com\nbob@example.com, carol@example.com\r\n",
        "MCP_ALLOWED_REDIRECT_URIS": (
            "https://oauth-redirect.googleusercontent.com/r/user-1\n"
            "https://oauth-redirect.googleusercontent.com/r/user-2\r\n"
            "https://oauth-redirect.googleusercontent.com/r/user-3"
        ),
    }
    multiline_auth = MCPAuth.from_env(env=multiline_env)
    assert multiline_auth.redirect_policy.is_allowed("https://oauth-redirect.googleusercontent.com/r/user-1")
    assert multiline_auth.redirect_policy.is_allowed("https://oauth-redirect.googleusercontent.com/r/user-2")
    assert multiline_auth.redirect_policy.is_allowed("https://oauth-redirect.googleusercontent.com/r/user-3")
    assert "https://oauth-redirect.googleusercontent.com" not in multiline_auth.redirect_policy.allowed_origins

    # GOOGLE_ENFORCE_HD_DOMAINS wired into both client-id/secret and client-secret-json modes.
    hd_env = {**base_env, "MCP_GOOGLE_ENFORCE_HD_DOMAINS": "corp.example\npartner.example"}
    hd_auth = MCPAuth.from_env(env=hd_env)
    assert isinstance(hd_auth.identity_provider, GoogleIdentityProvider)
    assert hd_auth.identity_provider.enforce_hd_for_domains == frozenset({"corp.example", "partner.example"})

    hd_json_auth = MCPAuth.from_env(env={**json_env, "MCP_GOOGLE_ENFORCE_HD_DOMAINS": "corp.example"})
    assert isinstance(hd_json_auth.identity_provider, GoogleIdentityProvider)
    assert hd_json_auth.identity_provider.enforce_hd_for_domains == frozenset({"corp.example"})

    # Explicit kwarg overrides env var.
    hd_override = MCPAuth.from_env(env=hd_env, google_enforce_hd_for_domains=["override.example"])
    assert isinstance(hd_override.identity_provider, GoogleIdentityProvider)
    assert hd_override.identity_provider.enforce_hd_for_domains == frozenset({"override.example"})


def test_anti_requirements_branding_and_shared_relay_exclusion():
    """ANTI-01 & ANTI-10: Zero consumer branding in src/ and no shared relay hosts in built-in presets."""
    src_root = Path(__file__).parent.parent / "src" / "altissimo" / "mcp_auth"
    forbidden = ("advocu", "ADVOCU_MCP_", "__Host-advocu")
    for py_file in src_root.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in text, f"Forbidden consumer token {token!r} found in {py_file}"

    # No src/altissimo/__init__.py (PEP 420 namespace package).
    assert not (Path(__file__).parent.parent / "src" / "altissimo" / "__init__.py").exists()
    assert (src_root / "py.typed").exists()

    for preset in (ANTIGRAVITY, DEFAULT_REDIRECT_PRESETS):
        for uri in (*preset.exact_uris, *preset.prefixes):
            assert "oauth-redirect.googleusercontent.com" not in uri

    for removed in (
        "GOOGLE",
        "MIN_SIGNING_KEY_BYTES",
        "OAuthCompatMiddleware",
        "RedirectPolicy",
        "build_transport_security",
        "is_allowed_redirect_uri",
    ):
        assert removed not in mcp_auth_pkg.__all__
        assert not hasattr(mcp_auth_pkg, removed)

    assert MIN_SIGNING_KEY_BYTES == 32
    assert isinstance(AnyHttpUrl(BASE_HTTPS), AnyHttpUrl)
    assert "altissimo.mcp_auth" in sys.modules
