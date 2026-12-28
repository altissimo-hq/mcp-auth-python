# Security Policy

## Supported Versions

Security fixes are released on the latest `0.x` minor version of `altissimo-mcp-auth`.

| Version | Supported |
|---|---|
| `0.2.x` | Yes |
| `< 0.2.0` | No (upgrade to the latest release) |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately through one of these channels:

1. **GitHub Private Vulnerability Reporting (preferred):**
   [Report a vulnerability](https://github.com/altissimo-hq/mcp-auth-python/security/advisories/new) on `altissimo-hq/mcp-auth-python`.
2. **Email:** `security@altissimo.io`

### What to include

- A clear description of the vulnerability and affected `altissimo-mcp-auth` version.
- Minimal reproduction steps, request/response traces (with secrets redacted), or a proof-of-concept test.
- Any relevant deployment details (identity provider, refresh store, `mcp` SDK version, proxy/ASGI setup).

### Response Process

- We aim to acknowledge reports within **3 business days** and provide an initial assessment or remediation timeline within **7 business days**.
- Once a fix is ready, we coordinate disclosure and publish a GitHub Security Advisory alongside the patched PyPI release.
