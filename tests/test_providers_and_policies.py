"""Tests for Identity, GoogleIdentityProvider, OIDCIdentityProvider, and AccessPolicy."""

from __future__ import annotations

import json
from typing import Any, cast

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from altissimo.mcp_auth import (
    AllOf,
    AllowAll,
    AllowDomains,
    AllowEmails,
    AnyOf,
    CallablePolicy,
    GoogleIdentityProvider,
    Identity,
    IdentityVerificationError,
    OIDCIdentityProvider,
    PolicyDecision,
)
from altissimo.mcp_auth.google import GoogleAccessDeniedError
from altissimo.mcp_auth.testing import assert_identity_provider_contract


def _rsa_jwk_pair(kid: str) -> tuple[Any, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    return priv, jwk


def _ec_jwk_pair(kid: str) -> tuple[Any, dict[str, Any]]:
    priv = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(ECAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "ES256"
    return priv, jwk


def test_identity_normalization_and_immutability():
    ident = Identity(
        provider="google",
        subject="sub-123",
        email="  Alice@Example.COM  ",
        email_verified=True,
        name=" Alice ",
        domain=" Example.COM ",
        claims={"roles": ["admin"]},
    )
    assert ident.email == "alice@example.com"
    assert ident.domain == "example.com"
    assert ident.name == "Alice"
    assert ident.email_verified is True
    claims_any: Any = ident.claims
    with pytest.raises(TypeError):
        claims_any["roles"] = []

    non_bool_verified: Any = "true"
    blank = Identity(provider="oidc", subject="u2", email="   ", email_verified=non_bool_verified)
    assert blank.email is None
    assert blank.email_verified is False


async def test_google_identity_provider_pkce_nonce_hd_and_contract(tmp_path):
    captured_token_forms: list[str] = []

    def token_handler(request: httpx.Request) -> httpx.Response:
        captured_token_forms.append(request.content.decode("utf-8"))
        if "code=bad-code" in request.content.decode("utf-8"):
            return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(200, json={"id_token": "fake-google-id-token"})

    claims_to_return: dict[str, Any] = {
        "iss": "https://accounts.google.com",
        "sub": "google-sub-42",
        "email": "User@Example.Org",
        "email_verified": True,
        "hd": "example.org",
        "name": "Org User",
        "nonce": "test-nonce",
    }

    secret_file = tmp_path / "client_secret.json"
    secret_file.write_text(json.dumps({"web": {"client_id": "g-cid", "client_secret": "g-csec"}}), encoding="utf-8")

    provider = GoogleIdentityProvider.from_client_secret_json(
        secret_file,
        hosted_domain="example.org",
        enforce_hd_for_domains=["example.org"],
        verify_id_token=lambda _tok, _aud: dict(claims_to_return),
        transport=httpx.MockTransport(token_handler),
    )
    assert provider.name == "google"

    ident = await assert_identity_provider_contract(
        provider,
        valid_code="good-code",
        invalid_code="bad-code",
        nonce="test-nonce",
    )
    assert ident.subject == "google-sub-42"
    assert ident.email == "user@example.org"
    assert ident.domain == "example.org"
    assert any("code_verifier=test-verifier" in form for form in captured_token_forms)

    # Consumer Google account spoofing @example.org without hd is denied!
    claims_to_return["hd"] = None
    with pytest.raises(GoogleAccessDeniedError, match="Workspace domain"):
        await provider.exchange_code(
            code="good-code", redirect_uri="https://mcp.example.com/oauth/google/callback", nonce="test-nonce"
        )

    # External @gmail.com collaborator is NOT blocked by enforce_hd_for_domains=["example.org"]!
    claims_to_return["email"] = "collab@gmail.com"
    claims_to_return["hd"] = None
    ext = await provider.exchange_code(
        code="good-code",
        redirect_uri="https://mcp.example.com/oauth/google/callback",
        nonce="test-nonce",
    )
    assert ext.email == "collab@gmail.com"
    assert ext.domain is None

    # Unverified email is denied.
    claims_to_return["email_verified"] = False
    with pytest.raises(GoogleAccessDeniedError, match="not verified"):
        await provider.exchange_code(
            code="good-code",
            redirect_uri="https://mcp.example.com/oauth/google/callback",
            nonce="test-nonce",
        )

    # Wrong nonce is rejected.
    claims_to_return["email_verified"] = True
    with pytest.raises(IdentityVerificationError, match="nonce"):
        await provider.exchange_code(
            code="good-code",
            redirect_uri="https://mcp.example.com/oauth/google/callback",
            nonce="different-nonce",
        )


def _make_mock_oidc_harness() -> tuple[
    OIDCIdentityProvider,
    list[float],
    list[list[dict[str, Any]]],
    list[int],
    list[str],
    Any,
    Any,
    dict[str, Any],
    dict[str, Any],
]:
    issuer = "https://idp.example.com"
    now = [1_700_000_000.0]
    rsa_priv1, rsa_jwk1 = _rsa_jwk_pair("kid-1")
    ec_priv2, ec_jwk2 = _ec_jwk_pair("kid-2")
    active_jwks: list[list[dict[str, Any]]] = [[rsa_jwk1]]
    jwks_fetches = [0]
    next_id_token = [""]

    def idp_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == f"{issuer}/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "authorization_endpoint": f"{issuer}/oauth2/authorize",
                    "token_endpoint": f"{issuer}/oauth2/token",
                    "jwks_uri": f"{issuer}/oauth2/jwks",
                },
            )
        if url == f"{issuer}/oauth2/jwks":
            jwks_fetches[0] += 1
            return httpx.Response(200, json={"keys": list(active_jwks[0])})
        if url == f"{issuer}/oauth2/token":
            if "code=invalid" in request.content.decode("utf-8"):
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json={"id_token": next_id_token[0]})
        return httpx.Response(404)

    provider = OIDCIdentityProvider(
        issuer_url=issuer,
        client_id="mcp-client-1",
        client_secret="oidc-secret",
        jwks_refresh_min_interval_seconds=30.0,
        transport=httpx.MockTransport(idp_handler),
        clock=lambda: now[0],
    )
    base_claims: dict[str, Any] = {
        "iss": issuer,
        "sub": "oidc-sub-1",
        "aud": "mcp-client-1",
        "exp": int(now[0]) + 600,
        "iat": int(now[0]),
        "nonce": "test-nonce",
        "email": "Bob@Corp.Example",
        "email_verified": True,
        "name": "Bob",
    }
    return provider, now, active_jwks, jwks_fetches, next_id_token, rsa_priv1, ec_priv2, ec_jwk2, base_claims


async def test_oidc_provider_core_id_token_validation():
    """REQ-EXT-04: OIDC Core 1.0 §3.1.3.7 claim checks and asymmetric algorithm allowlist."""
    issuer = "https://idp.example.com"
    with pytest.raises(ValueError, match="asymmetric"):
        OIDCIdentityProvider(issuer_url=issuer, client_id="c1", allowed_algorithms=["HS256"])
    with pytest.raises(ValueError, match="asymmetric"):
        OIDCIdentityProvider(issuer_url=issuer, client_id="c1", allowed_algorithms=["none"])
    with pytest.raises(ValueError, match="https://"):
        OIDCIdentityProvider(issuer_url="http://idp.example.com", client_id="c1")

    provider, now, _active_jwks, jwks_fetches, next_id_token, rsa_priv1, _ec_priv2, _ec_jwk2, base_claims = (
        _make_mock_oidc_harness()
    )

    def mint(claims: dict[str, Any]) -> str:
        return jwt.encode(claims, rsa_priv1, algorithm="RS256", headers={"kid": "kid-1"})

    next_id_token[0] = mint(base_claims)
    ident = await assert_identity_provider_contract(
        provider,
        valid_code="ok-code",
        invalid_code="invalid",
        nonce="test-nonce",
    )
    assert ident.email == "bob@corp.example"
    assert ident.email_verified is True
    assert jwks_fetches[0] == 1

    next_id_token[0] = mint({**base_claims, "aud": ["mcp-client-1", "other-app"]})
    with pytest.raises(IdentityVerificationError, match="azp"):
        await provider.exchange_code(
            code="ok", redirect_uri="https://mcp.example.com/oauth/oidc/callback", nonce="test-nonce"
        )

    next_id_token[0] = mint({**base_claims, "aud": ["mcp-client-1", "other-app"], "azp": "mcp-client-1"})
    multi_aud_ok = await provider.exchange_code(
        code="ok", redirect_uri="https://mcp.example.com/oauth/oidc/callback", nonce="test-nonce"
    )
    assert multi_aud_ok.subject == "oidc-sub-1"

    next_id_token[0] = jwt.encode(base_claims, "s" * 40, algorithm="HS256")
    with pytest.raises(IdentityVerificationError, match="Disallowed"):
        await provider.exchange_code(
            code="ok", redirect_uri="https://mcp.example.com/oauth/oidc/callback", nonce="test-nonce"
        )

    for bad_override, match in [
        ({"exp": int(now[0]) - 120}, "expired"),
        ({"iat": int(now[0]) + 120}, "future iat"),
        ({"iss": "https://evil.example.com"}, "issuer"),
        ({"nonce": "wrong-nonce"}, "nonce"),
        ({"aud": "wrong-client"}, "audience"),
    ]:
        next_id_token[0] = mint({**base_claims, **bad_override})
        with pytest.raises(IdentityVerificationError, match=match):
            await provider.exchange_code(
                code="ok", redirect_uri="https://mcp.example.com/oauth/oidc/callback", nonce="test-nonce"
            )


async def test_oidc_provider_rate_limited_jwks_rotation():
    """REQ-EXT-04: Unknown kid refreshes JWKS only after the configured cooldown."""
    provider, now, active_jwks, jwks_fetches, next_id_token, rsa_priv1, ec_priv2, ec_jwk2, base_claims = (
        _make_mock_oidc_harness()
    )
    next_id_token[0] = jwt.encode(base_claims, rsa_priv1, algorithm="RS256", headers={"kid": "kid-1"})
    await provider.exchange_code(
        code="ok", redirect_uri="https://mcp.example.com/oauth/oidc/callback", nonce="test-nonce"
    )
    assert jwks_fetches[0] == 1

    active_jwks[0] = [*active_jwks[0], ec_jwk2]
    next_id_token[0] = jwt.encode(base_claims, ec_priv2, algorithm="ES256", headers={"kid": "kid-2"})
    with pytest.raises(IdentityVerificationError, match="No matching OIDC signing key"):
        await provider.exchange_code(
            code="ok", redirect_uri="https://mcp.example.com/oauth/oidc/callback", nonce="test-nonce"
        )
    assert jwks_fetches[0] == 1

    now[0] += 35.0
    rotated_ident = await provider.exchange_code(
        code="ok", redirect_uri="https://mcp.example.com/oauth/oidc/callback", nonce="test-nonce"
    )
    assert rotated_ident.subject == "oidc-sub-1"
    assert jwks_fetches[0] == 2


async def test_oidc_provider_never_defaults_email_verified_to_true():
    """REQ-EXT-04: Missing or non-boolean email_verified maps to False (e.g. Entra ID)."""
    provider, _now, _active_jwks, _jwks_fetches, next_id_token, rsa_priv1, _ec_priv2, _ec_jwk2, base_claims = (
        _make_mock_oidc_harness()
    )
    entra_claims = {k: v for k, v in base_claims.items() if k != "email_verified"} | {"oid": "o-1", "tid": "t-1"}
    next_id_token[0] = jwt.encode(entra_claims, rsa_priv1, algorithm="RS256", headers={"kid": "kid-1"})
    entra_ident = await provider.exchange_code(
        code="ok", redirect_uri="https://mcp.example.com/oauth/oidc/callback", nonce="test-nonce"
    )
    assert entra_ident.email_verified is False
    assert entra_ident.claims["oid"] == "o-1"
    assert entra_ident.claims["tid"] == "t-1"


async def test_access_policies_and_combinators():
    verified = Identity(
        provider="google", subject="sub-1", email="alice@example.com", email_verified=True, domain="example.com"
    )
    unverified = Identity(provider="oidc", subject="sub-2", email="alice@example.com", email_verified=False)
    consumer = Identity(provider="google", subject="sub-3", email="alice@example.com", email_verified=True, domain=None)

    assert (await AllowAll().check_sign_in(verified)).allowed is True
    assert (await AllowAll().check_sign_in(unverified)).allowed is False
    assert (await AllowAll(require_verified_email=False).check_sign_in(unverified)).allowed is True

    em = AllowEmails(["Alice@Example.com"], allowed_subs=["sub-1"])
    assert (await em.check_access(verified)).allowed is True
    assert (await em.check_access(consumer)).allowed is False
    assert (await em.check_access(unverified)).allowed is False
    assert em.should_log_unpinned_subject is False
    assert AllowEmails(["alice@example.com"]).should_log_unpinned_subject is True

    dom = AllowDomains(["example.com"], require_matching_hd=True)
    assert (await dom.check_sign_in(verified)).allowed is True
    assert (await dom.check_sign_in(consumer)).allowed is False
    assert (await AllowDomains(["example.com"], require_matching_hd=False).check_sign_in(consumer)).allowed is True

    # Combinators (& / |) merge extra_claims and intersect scopes.
    p1 = CallablePolicy(lambda _i: PolicyDecision(allowed=True, scopes=("a", "b"), extra_claims={"k1": 1}))
    p2 = CallablePolicy(lambda _i: PolicyDecision(allowed=True, scopes=("b", "c"), extra_claims={"k2": 2}))
    combined = p1 & p2
    assert isinstance(combined, AllOf)
    res = await combined.check_sign_in(verified)
    assert res.allowed is True
    assert res.scopes == ("b",)
    assert dict(res.extra_claims or {}) == {"k1": 1, "k2": 2}

    either = AllowEmails(["other@example.com"]) | p2
    assert isinstance(either, AnyOf)
    res_or = await either.check_sign_in(verified)
    assert res_or.allowed is True
    assert dict(res_or.extra_claims or {}) == {"k2": 2}


async def test_oidc_jwks_cache_expires_removed_key_and_enforces_jwk_alg():
    """#16: expired JWKS cache drops removed IdP keys and rejects JWK alg mismatch."""
    issuer = "https://idp.example.com"
    priv_a, jwk_a = _rsa_jwk_pair("kid-a")
    jwk_a["alg"] = "RS256"
    _priv_b, jwk_b = _rsa_jwk_pair("kid-b")
    jwk_b["alg"] = "RS256"

    active_jwks = [[jwk_a]]
    jwks_fetches = [0]
    now = [1_700_000_000.0]

    def _mint(priv: Any, kid: str, alg: str = "RS256") -> str:
        return jwt.encode(
            {
                "iss": issuer,
                "sub": "u-1",
                "aud": "cid",
                "exp": int(now[0]) + 600,
                "iat": int(now[0]),
                "nonce": "n1",
                "email": "u@example.com",
                "email_verified": True,
            },
            priv,
            algorithm=alg,
            headers={"kid": kid},
        )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "authorization_endpoint": f"{issuer}/authorize",
                    "token_endpoint": f"{issuer}/token",
                    "jwks_uri": f"{issuer}/jwks.json",
                },
            )
        if request.url.path == "/jwks.json":
            jwks_fetches[0] += 1
            return httpx.Response(
                200,
                headers={"cache-control": "public, max-age=600"},
                json={"keys": active_jwks[0]},
            )
        if request.url.path == "/token":
            alg = request.content.decode().split("code=")[-1].split("&")[0]
            return httpx.Response(200, json={"id_token": _mint(priv_a, "kid-a", alg=alg)})
        return httpx.Response(404)

    provider = OIDCIdentityProvider(
        issuer_url=issuer,
        client_id="cid",
        client_secret="sec",
        allowed_algorithms=("RS256", "RS384"),
        transport=httpx.MockTransport(handler),
        clock=lambda: now[0],
    )

    ident = await provider.exchange_code(code="RS256", redirect_uri="https://srv.example/cb", nonce="n1")
    assert ident.subject == "u-1"
    assert jwks_fetches[0] == 1

    # JWK alg mismatch (token signed RS384 against RS256-tagged JWK) is rejected.
    with pytest.raises(IdentityVerificationError, match="JWK alg"):
        await provider.exchange_code(code="RS384", redirect_uri="https://srv.example/cb", nonce="n1")

    # IdP removes key A and rotates to key B; after max-age (600s), cached key A expires and is rejected.
    active_jwks[0] = [jwk_b]
    now[0] += 601.0
    with pytest.raises(IdentityVerificationError, match="No matching OIDC signing key"):
        await provider.exchange_code(code="RS256", redirect_uri="https://srv.example/cb", nonce="n1")
    assert jwks_fetches[0] == 2


async def test_google_and_oidc_constructor_and_verification_edge_cases():
    """#22: cover remaining validation branches in GoogleIdentityProvider and OIDCIdentityProvider."""
    from altissimo.mcp_auth.oidc import _parse_jwks_cache_ttl

    assert _parse_jwks_cache_ttl(None, default_ttl=3600) == 3600
    assert _parse_jwks_cache_ttl("no-store", default_ttl=3600) == 300
    assert _parse_jwks_cache_ttl("max-age=notanint", default_ttl=3600) == 3600
    assert _parse_jwks_cache_ttl("public", default_ttl=3600) == 3600

    with pytest.raises(ValueError, match="jwks_cache_ttl_seconds"):
        OIDCIdentityProvider(issuer_url="https://idp.example.com", client_id="cid", jwks_cache_ttl_seconds=10)
    with pytest.raises(ValueError, match="query, fragment"):
        OIDCIdentityProvider(issuer_url="https://idp.example.com?a=1", client_id="cid")
    with pytest.raises(ValueError, match="must use https"):
        OIDCIdentityProvider(issuer_url="http://idp.example.com", client_id="cid")

    g_bad_json = GoogleIdentityProvider(
        client_id="gid",
        client_secret="gsec",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="not-json")),
        verify_id_token=lambda _tok, _aud: {},
    )
    with pytest.raises(IdentityVerificationError, match="Invalid JSON"):
        await g_bad_json.exchange_code(code="c", redirect_uri="https://srv/cb")

    g_bad_claims = GoogleIdentityProvider(
        client_id="gid",
        client_secret="gsec",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"id_token": "tok"})),
        verify_id_token=cast("Any", lambda _tok, _aud: "not-a-mapping"),
    )
    with pytest.raises(IdentityVerificationError, match="invalid claims"):
        await g_bad_claims.exchange_code(code="c", redirect_uri="https://srv/cb")

    g_bad_sub = GoogleIdentityProvider(
        client_id="gid",
        client_secret="gsec",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"id_token": "tok"})),
        verify_id_token=lambda _tok, _aud: {"iss": "https://accounts.google.com", "sub": "   "},
    )
    with pytest.raises(IdentityVerificationError, match="missing sub"):
        await g_bad_sub.exchange_code(code="c", redirect_uri="https://srv/cb")
