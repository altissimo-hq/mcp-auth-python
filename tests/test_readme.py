import re
from pathlib import Path

from starlette.testclient import TestClient


def test_readme_example_builds_a_working_app(monkeypatch):
    readme = (Path(__file__).parent.parent / "README.md").read_text()
    match = re.search(r"```python\n(.*?)```", readme, re.S)
    assert match is not None
    for name, value in {
        "BASE_URL": "https://notes.example.com",
        "GOOGLE_CLIENT_ID": "id",
        "GOOGLE_CLIENT_SECRET": "secret",
        "SIGNING_KEY": "k" * 40,
        "ALLOWED_EMAILS": "owner@example.com",
    }.items():
        monkeypatch.setenv(f"NOTES_MCP_{name}", value)
    namespace: dict = {}
    exec(match.group(1), namespace)
    with TestClient(namespace["create_app"](), base_url="https://notes.example.com") as http:
        assert http.get("/health").json() == {"ok": True}
        assert http.post("/mcp", json={}).status_code == 401
