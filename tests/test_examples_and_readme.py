"""Smoke tests for examples/hello_world and README quickstart."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from starlette.testclient import TestClient

from altissimo.mcp_auth import AllowEmails, MCPAuth
from altissimo.mcp_auth.testing import FakeIdentityProvider, OAuthTestClient

KEY = "h" * 48


def test_hello_world_example_builds_and_serves_health_and_401():
    app_path = Path(__file__).parent.parent / "examples" / "hello_world" / "app.py"
    spec = importlib.util.spec_from_file_location("hello_world_example", app_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    app = module.create_app(
        env={
            "MCP_BASE_URL": "http://127.0.0.1:8080",
            "MCP_SIGNING_KEY": KEY,
            "MCP_GOOGLE_CLIENT_ID": "demo-gid",
            "MCP_GOOGLE_CLIENT_SECRET": "demo-gsec",
            "MCP_ALLOWED_EMAILS": "owner@example.com",
            "HOST": "127.0.0.1",
        }
    )
    with TestClient(app, base_url="http://127.0.0.1:8080") as http:
        assert http.get("/health").json() == {"ok": True, "service": "hello-world-mcp"}
        assert http.post("/mcp", json={}).status_code == 401
        assert http.get("/.well-known/oauth-authorization-server").status_code == 200
        assert http.get("/.well-known/oauth-protected-resource").status_code == 200
        assert http.get("/.well-known/oauth-protected-resource/mcp").status_code == 200


def test_readme_quickstart_structure():
    readme = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    assert 'pip install "altissimo-mcp-auth>=0.1,<0.2"' in readme
    assert 'pip install "altissimo-mcp-auth[google]>=0.1,<0.2"' in readme
    assert "current_identity()" in readme
    assert "MCPAuth.from_env" in readme

    # Verify the same quickstart pattern works end-to-end with FakeIdentityProvider.
    from mcp.server.mcpserver import MCPServer

    auth = MCPAuth(
        base_url="http://127.0.0.1:8000",
        signing_keys=KEY,
        identity_provider=FakeIdentityProvider(),
        policy=AllowEmails(["owner@example.com"]),
        server_name="Hello World MCP",
    )
    server = MCPServer(name="hello-world", **auth.server_kwargs())

    @server.tool()
    def hello_world() -> str:
        from altissimo.mcp_auth import current_identity

        ident = current_identity()
        return f"Hello, {ident.email} ({ident.subject})!"

    app = auth.build_http_app(server, host="127.0.0.1")
    with OAuthTestClient(app, base_url="http://127.0.0.1:8000") as client:
        client.authenticate(redirect_uri="http://127.0.0.1:50000/cb")
        assert client.call_tool("hello_world")["content"][0]["text"] == "Hello, owner@example.com (user-123)!"


def test_gcp_mcp_demo_example_matches_terraform_env_and_whoami():
    import json

    from altissimo.mcp_auth import InMemoryRefreshTokenStore

    app_path = Path(__file__).parent.parent / "examples" / "demo" / "app.py"
    spec = importlib.util.spec_from_file_location("mcp_demo_example", app_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    # 1. Cloud Run Terraform env initializes cleanly with FirestoreRefreshTokenStore.
    tf_env = {
        "K_SERVICE": "mcp-demo",
        "DEMO_MCP_ALLOW_GEMINI": "true",
        "DEMO_MCP_ALLOWED_EMAILS": "owner@example.com,personal@gmail.com",
        "DEMO_MCP_BASE_URL": "https://mcp-demo-123456.us-central1.run.app",
        "DEMO_MCP_FIRESTORE_PROJECT": "demo-project-id",
        "DEMO_MCP_GOOGLE_CLIENT_ID": "demo-gid",
        "DEMO_MCP_GOOGLE_CLIENT_SECRET": "demo-gsec",
        "DEMO_MCP_SIGNING_KEY": KEY,
        "DEMO_MCP_REFRESH_STORE": "firestore",
    }
    prod_app = module.create_app(env=tf_env)
    with TestClient(prod_app, base_url=tf_env["DEMO_MCP_BASE_URL"]) as http:
        assert http.get("/health", headers={"Host": "probe"}).json() == {"ok": True}
        assert http.post("/mcp", json={}).status_code == 401

    # 2. End-to-end whoami + DEMO_MCP_ALLOW_GEMINI relay callback works via DCR.
    demo_app = module.create_app(
        env=tf_env,
        identity_provider=FakeIdentityProvider(),
        refresh_store=InMemoryRefreshTokenStore(),
        allow_ephemeral_refresh_store=True,
    )
    with OAuthTestClient(demo_app, base_url=tf_env["DEMO_MCP_BASE_URL"]) as client:
        gemini_cb = "https://oauth-redirect.googleusercontent.com/r/per-user-id"
        client.authenticate(redirect_uri=gemini_cb)
        res = client.call_tool("whoami")
        payload = json.loads(res["content"][0]["text"])
        assert payload["email"] == "owner@example.com"
        assert payload["subject"] == "user-123"
        assert payload["registration"] == "dcr"

    # 3. With DEMO_MCP_ALLOW_GEMINI=false, shared Gemini relay callback is rejected!
    strict_app = module.create_app(
        env={**tf_env, "DEMO_MCP_ALLOW_GEMINI": "false"},
        identity_provider=FakeIdentityProvider(),
        refresh_store=InMemoryRefreshTokenStore(),
        allow_ephemeral_refresh_store=True,
    )
    with TestClient(strict_app, base_url=tf_env["DEMO_MCP_BASE_URL"]) as http:
        rejected = http.post(
            "/register",
            json={
                "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/per-user-id"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert rejected.status_code == 400
        assert rejected.json()["error"] == "invalid_redirect_uri"
