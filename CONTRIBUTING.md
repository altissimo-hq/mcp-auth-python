# Contributing to `altissimo-mcp-auth`

Contributions, bug reports, and live MCP client compatibility updates are welcome.

## Development Setup

This repository uses [uv](https://docs.astral.sh/uv/) for dependency management, [Ruff](https://docs.astral.sh/ruff/) for linting and formatting, [ty](https://docs.astral.sh/ty/) for type checking, and `pytest` for tests.

```bash
uv sync --locked
uv run pre-commit install
```

## Running Checks

Before opening a pull request, make sure all checks pass:

```bash
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run pytest --cov=altissimo --cov-report=term-missing
```

CI runs these checks across Python 3.11–3.15, against both the `mcp` floor (`2.4.*`) and latest `2.x`, with `--resolution lowest-direct`, and verifies wheel packaging and core-only (`[google]`-free) extras isolation.

## Repository Conventions

- **PEP 420 namespace package:** `altissimo` is a shared namespace package. Never add `src/altissimo/__init__.py`.
- **Keep `[google]` optional:** Never import `google.auth` or `google.oauth2` at top level in `src/altissimo/mcp_auth/`.
- **Security invariants:** Read [.agents/rules/mcp-oauth.md](.agents/rules/mcp-oauth.md) before modifying OAuth, crypto, consent, CIMD, or store code. Every security invariant has dedicated regression tests.
- **Docstrings and comments:** Follow [.agents/rules/code-comments.md](.agents/rules/code-comments.md) (Google-style reference docstrings for public APIs in `__all__`; keep inline comments rare and focused on non-obvious constraints).
- **Client compatibility updates:** If a live MCP client changes its callback URL, CIMD metadata, or `resource` behavior, include evidence and update [docs/client-compatibility.md](docs/client-compatibility.md).

## Security Vulnerabilities

Please **do not** report suspected security vulnerabilities in public issues or pull requests. Follow the private reporting process in [SECURITY.md](SECURITY.md).
