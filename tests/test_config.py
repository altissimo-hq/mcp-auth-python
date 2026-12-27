import asyncio
import time

import pytest
from starlette.testclient import TestClient

from altissimo.mcp_auth import AppInfo
from altissimo.mcp_auth import GoogleAuthConfig
from altissimo.mcp_auth import GoogleOAuthProvider
from altissimo.mcp_auth import InMemoryRefreshTokenStore
from altissimo.mcp_auth import email_log_id
from tests.helpers import DEMO_APP
from tests.helpers import make_app

BASE_URL = "https://demo-mcp.example.com"
ENV = {
    "DEMO_MCP_BASE_URL": BASE_URL,
    "DEMO_MCP_GOOGLE_CLIENT_ID": "client-id",
    "DEMO_MCP_GOOGLE_CLIENT_SECRET": "client-secret",
    "DEMO_MCP_SIGNING_KEY": "k" * 40,
    "DEMO_MCP_ALLOWED_EMAILS": "owner@example.com",
}


def make_provider(app: AppInfo) -> GoogleOAuthProvider:
    config = GoogleAuthConfig(
        app=app,
        base_url=BASE_URL,
        google_client_id="client-id",
        google_client_secret="client-secret",
        signing_key="k" * 40,
        allowed_emails=frozenset({"owner@example.com"}),
    )
    return GoogleOAuthProvider(config, refresh_store=InMemoryRefreshTokenStore())


@pytest.mark.parametrize("app_id", ["", "Demo", "1demo", "demo-app", "demo;app", "a" * 41, "demo\n"])
def test_app_id_rejects_values_unsafe_in_cookies_and_env_names(app_id):
    with pytest.raises(ValueError, match="app_id"):
        AppInfo(app_id=app_id, display_name="Demo")


def test_app_info_defaults_and_overrides():
    assert DEMO_APP.env("BASE_URL") == "DEMO_MCP_BASE_URL"
    assert DEMO_APP.access_description == "your Demo account"
    custom = AppInfo(app_id="demo", display_name="Demo", env_prefix="OTHER_", access_description="saved notes")
    assert custom.env("BASE_URL") == "OTHER_BASE_URL"
    with pytest.raises(ValueError, match="env_prefix"):
        AppInfo(app_id="demo", display_name="Demo", env_prefix="lower_")
    with pytest.raises(ValueError, match="display_name"):
        AppInfo(app_id="demo", display_name=" ")


@pytest.mark.parametrize("missing", sorted(ENV))
def test_from_env_names_the_missing_variable(missing):
    env = {k: v for k, v in ENV.items() if k != missing}
    with pytest.raises(ValueError, match=missing):
        GoogleAuthConfig.from_env(DEMO_APP, env=env)


def test_from_env_rejects_short_signing_key_and_defaults_collection():
    with pytest.raises(ValueError, match="DEMO_MCP_SIGNING_KEY must be at least 32 bytes"):
        GoogleAuthConfig.from_env(DEMO_APP, env={**ENV, "DEMO_MCP_SIGNING_KEY": "too-short"})
    assert GoogleAuthConfig.from_env(DEMO_APP, env=ENV).firestore_collection == "demo_refresh_families"


def test_tokens_from_one_app_are_refused_by_another_sharing_its_key():
    demo = make_provider(DEMO_APP)
    other = make_provider(AppInfo(app_id="other", display_name="Other"))
    tokens = demo._mint_tokens(client_id="c", email="owner@example.com", scopes=[], resource=None)

    assert asyncio.run(demo.load_access_token(tokens.access_token)) is not None
    assert asyncio.run(other.load_access_token(tokens.access_token)) is None


def test_advocu_wire_names_are_stable():
    """Changing any of these values signs out everyone using a deployed advocu server."""
    provider = make_provider(AppInfo(app_id="advocu", display_name="Advocu"))
    assert provider.consent_cookie_name == "__Host-advocu_consent"
    assert provider.signin_cookie_name == "__Host-advocu_signin"
    assert provider.config.firestore_collection == "advocu_refresh_families"
    assert provider._derive_client_secret("v") == "e48cf074b85e6f87cc14825e0fb5d4dc827cc6b5386909447321956947ad23af"
    assert provider._hash_signin_nonce("v") == "4ad68402a0d2d20819b50b4bbb084fc4a4de4d2457e8e5ab1cf02f46c6dfe76c"
    assert provider._hash_csrf_token("v") == "882e95fdf52a54e83892c3f9ecefe9b7d151556435919108d56d04c06bf4933c"
    assert email_log_id("Owner@Example.com ", "k" * 40, provider.config.app) == "570fa27e9f42"
    token = provider._encode_jwt({}, typ="access", ttl_seconds=60, now=int(time.time()))
    assert provider._token_type("access") == "advocu_access"
    claims = provider._decode_jwt(token, expected_typ="access")
    assert claims is not None
    assert claims["typ"] == "advocu_access"


def test_consent_page_escapes_configured_names(monkeypatch):
    app = AppInfo(app_id="demo", display_name="<b>Demo</b>", access_description="<i>notes</i>")
    provider = make_provider(app)
    state = provider._encode_jwt(
        {"redirect_uri": "https://claude.ai/api/mcp/auth_callback", "client_id": "c", "code_challenge": "x"},
        typ="consent",
        ttl_seconds=60,
    )
    with TestClient(make_app(google_auth_config=provider.config), base_url=BASE_URL) as http:
        page = http.get("/oauth/consent", params={"state": state})
    assert page.status_code == 200
    assert "&lt;b&gt;Demo&lt;/b&gt;" in page.text
    assert "&lt;i&gt;notes&lt;/i&gt;" in page.text
    assert "<b>" not in page.text
    assert "<i>" not in page.text
