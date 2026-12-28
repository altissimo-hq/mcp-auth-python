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
    """#23: Extract and execute the actual README 5-Minute Quickstart code block."""
    import re
    import tomllib

    repo_root = Path(__file__).parent.parent
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    major, minor, *_ = (int(part) for part in pyproject["project"]["version"].split("."))
    minor_range = f">={major}.{minor},<{major}.{minor + 1}"

    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    assert f'pip install "altissimo-mcp-auth{minor_range}"' in readme
    assert f'pip install "altissimo-mcp-auth[google]{minor_range}"' in readme
    assert "current_identity()" in readme
    assert "MCPAuth.from_env" in readme

    section = readme.split("## 5-Minute Quickstart", 1)[1].split("## Key Features", 1)[0]
    match = re.search(r"```python\n(.*?)\n```", section, flags=re.DOTALL)
    assert match is not None
    quickstart_code = match.group(1)

    namespace: dict[str, object] = {}
    exec(compile(quickstart_code, "README.md#5-minute-quickstart", "exec"), namespace)  # noqa: S102
    assert "auth" in namespace
    assert "server" in namespace
    assert "app" in namespace

    # Swap only the upstream IdP in the executed snippet to verify full sign-in & tool call end-to-end.
    google_ctor = (
        'GoogleIdentityProvider(\n        client_id="YOUR_GOOGLE_CLIENT_ID",\n'
        '        client_secret="YOUR_GOOGLE_CLIENT_SECRET",\n    )'
    )
    adapted_code = quickstart_code.replace(google_ctor, "FakeIdentityProvider()").replace(
        "you@example.com", "owner@example.com"
    )
    ns_live: dict[str, object] = {"FakeIdentityProvider": FakeIdentityProvider}
    exec(compile(adapted_code, "README.md#5-minute-quickstart-live", "exec"), ns_live)  # noqa: S102
    live_auth = ns_live["auth"]
    assert isinstance(live_auth, MCPAuth)
    with OAuthTestClient(ns_live["app"], auth=live_auth) as client:
        client.authenticate(redirect_uri="http://127.0.0.1:50000/cb")
        assert client.call_tool("hello_world")["content"][0]["text"] == "Hello, owner@example.com (user-123)!"


def test_deployment_docs_public_paths_table_matches_runtime():
    """#23: Verify the public-paths table in docs/deployment-and-migration.md matches auth.public_paths()."""
    import re

    doc = (Path(__file__).parent.parent / "docs" / "deployment-and-migration.md").read_text(encoding="utf-8")
    exact_match = re.search(r"\|\s*\*\*Exact\*\*\s*\|\s*(.*?)\s*\|", doc)
    prefix_match = re.search(r"\|\s*\*\*Prefixes\*\*\s*\|\s*(.*?)\s*\|", doc)
    assert exact_match is not None
    assert prefix_match is not None

    doc_exact = set(re.findall(r"`(/[^`]+)`", exact_match.group(1)))
    doc_prefixes = {p for p in re.findall(r"`(/[^`]+)`", prefix_match.group(1)) if p.endswith("/") or p.endswith("-")}

    auth = MCPAuth(
        base_url="http://127.0.0.1:8000",
        signing_keys=KEY,
        identity_provider=FakeIdentityProvider(),
        policy=AllowEmails(["owner@example.com"]),
    )
    paths = auth.public_paths()
    assert set(paths.exact) == doc_exact
    assert set(paths.prefixes) == doc_prefixes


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
