# Deployment Guide & Migration Checklist

## 1. Cloud Run + Firestore Refresh Token Store

On any HTTPS deployment or Cloud Run (`K_SERVICE` set), `altissimo-mcp-auth` requires an explicit `refresh_store` (`firestore`, a custom `RefreshTokenStore`, or explicitly opted-in `stateless`).

`FirestoreRefreshTokenStore` uses a standalone Firestore REST client and **never** shares a client with your app's own Firestore database, allowing you to keep app databases read-only or place auth state in a separate project/database.

### Enable Firestore TTL on `expireAt`

Each refresh family document writes an `expireAt` RFC 3339 timestamp so Firestore automatically purges expired families.

#### Via `gcloud`

```bash
gcloud firestore fields ttls update expireAt \
  --collection-group=mcp_auth_refresh_families \
  --database='(default)' \
  --enable-ttl \
  --project="${PROJECT_ID}"
```

#### Via Terraform

```hcl
resource "google_firestore_field" "mcp_auth_refresh_ttl" {
  project    = var.project_id
  database   = "(default)"
  collection = "mcp_auth_refresh_families"
  field      = "expireAt"

  ttl_config {}
}
```

Grant your Cloud Run service account `roles/datastore.user` (write access on the target project/database).

### What Disconnecting a Connector Does (RFC 7009 `/revoke`)

- **Stateful stores (`FirestoreRefreshTokenStore`, `InMemoryRefreshTokenStore`, custom SQL/Redis store):** `POST /revoke` is enabled and advertised in `/.well-known/oauth-authorization-server`. Disconnecting a connector immediately revokes the refresh token family so no further tokens can be minted; already-issued access tokens expire naturally within `access_token_ttl` (default 1 hour).
- **`StatelessRefreshTokenStore`:** `/revoke` is disabled and omitted from AS metadata. Because there is no server-side family table, disconnecting a connector deletes tokens on the client side only; server-side revocation occurs on policy check (`check_refresh` / `check_access`), session expiry (`max_session_days`), or key rotation.

---

## 2. Co-Hosted Django / ASGI Behind GCP IAP or an Outer Proxy

### Wiring `sync_runner` and `wrap_asgi`

```python
from asgiref.sync import sync_to_async
from django.core.asgi import get_asgi_application
from mcp.server.mcpserver import MCPServer
from altissimo.mcp_auth import CallablePolicy, MCPAuth, current_identity, wrap_asgi

django_app = get_asgi_application()

# In local dev without MCP env vars, wrap_asgi(django_app, None) returns django_app unchanged.
auth = MCPAuth(
    base_url="https://app.example.com",
    signing_keys=SIGNING_KEYS,
    identity_provider=google_provider,
    policy=CallablePolicy(check_active_staff_user),  # on_access=None by default (zero per-request DB I/O)
    refresh_store=django_refresh_store,
    scopes=["myapp.admin"],
    sync_runner=lambda fn: sync_to_async(fn, thread_sensitive=True)(),
)

server = MCPServer(name="myapp", **auth.server_kwargs())
mcp_app = auth.build_http_app(server, host="0.0.0.0", json_response=True)
application = auth.wrap_asgi(django_app, mcp_app)
```

For **immediate revocation** without enabling `on_access` on every HTTP call, recheck your user/permission store inside your tool wrapper keyed on `current_identity().subject` (inside `sync_to_async`).

### Public Routes Contract (`auth.public_paths()`)

Configure your load balancer / GCP IAP bypass rules to allow these exact paths and prefixes (verified in CI against `auth.public_paths()`):

| Kind | Paths |
| :--- | :--- |
| **Exact** | `/mcp`, `/authorize`, `/token`, `/register` (when DCR enabled), `/revoke` (when stateful) |
| **Prefixes** | `/mcp/`, `/.well-known/oauth-`, `/oauth/` (covers `/oauth/consent`, `/oauth/start`, `/oauth/<provider>/callback`) |

Within `0.x`, the `/oauth/` prefix and standard OAuth paths are a stable route contract so infrastructure only exempts `/oauth/*` once.

---

## 3. Signing Key Rotation & DCR Client Revocation

Pass `signing_keys=[NEW_KEY, OLD_KEY]` (or `MCP_SIGNING_KEYS="new_key,old_key"`):

1. The first key signs all new tokens and sets the JWT `kid` header; all keys verify existing tokens.
2. Confidential DCR `client_secret`s are derived from the specific key (`kid`) that signed `client_id`, so existing connectors keep refreshing seamlessly during rotation.
3. Because DCR `client_id`s are stateless JWTs, removing `OLD_KEY` from `signing_keys` revokes every DCR client signed by `OLD_KEY`.

---

## 4. Onboarding Gemini Web Users (Per-User Relay Allowlist)

Gemini Web (`gemini.google.com`) registers via DCR using Google's shared multi-tenant OAuth relay host (`https://oauth-redirect.googleusercontent.com`). Because any third-party Google app or user connector can live under that shared origin, `altissimo-mcp-auth` intentionally excludes it from built-in presets (`ANTI-10`); operators must allowlist each user's exact relay URL.

Gemini does not display its callback URL in the UI before registration, so onboarding works via the server's `altissimo.mcp_auth` rejection log:

### Step-by-Step Onboarding

1. **User attempts to connect in Gemini Web:** The user adds `https://<your-host>/mcp` as a custom app/connector in `gemini.google.com`. The first attempt fails during `POST /register` with `invalid_redirect_uri`.
2. **Operator reads the rejected URIs from server logs:** `altissimo.mcp_auth` logs every rejected registration attempt at `WARNING` level with the exact `rejected` URI list:
   ```text
   WARNING:altissimo.mcp_auth:Rejected /register: no allowed redirect_uris (rejected=['https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<id>', 'https://oauth-redirect.googleusercontent.com/a/user_bound_custom-mcp-<id>', 'https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_custom-mcp-<id>', 'https://oauth-redirect-sandbox.googleusercontent.com/a/user_bound_custom-mcp-<id>', 'https://oauth-redirect-test.googleusercontent.com/r/user_bound_custom-mcp-<id>', 'https://oauth-redirect-test.googleusercontent.com/a/user_bound_custom-mcp-<id>'], user_agent='OpenAuth')
   ```
   Gemini submits **6** URIs (3 Google relay hosts — production, `-sandbox`, and `-test` — across `/r/` and `/a/` paths) sharing the same per-user connector ID (`user_bound_custom-mcp-<id>`). Pick **only the single production `/r/` URI**:
   ```text
   https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<id>
   ```
3. **Operator allowlists that exact URL** (choose static env config or a reloadable predicate below).
4. **User retries connecting in Gemini Web:** `POST /register` now filters the 6 submitted URIs down to the 1 approved production `/r/` URI (`INFO: Filtered /register redirect_uris: kept=1 dropped=5`), consent and sign-in complete, and **Gemini Mobile (iOS)** inherits the web connector automatically with no separate callback URL.

> **Note:** The `user_bound_custom-mcp-<id>` suffix is tied to that user's connector instance. If the user deletes and recreates the custom connector in Gemini, Gemini generates a new ID and you repeat steps 1–3.

### Multi-User Servers: Env Var vs. Reloadable `redirect_uri_predicate`

- **Environment variable (`<PREFIX>ALLOWED_REDIRECT_URIS`):** Simple for a single owner or a couple of users, but **every new Gemini web user requires a config change and redeploy**.
- **Reloadable allowlist via `redirect_uri_predicate` (no redeploy per user):** For multi-user Workspace servers, pass a `redirect_uri_predicate` backed by a short-TTL cache over your database, Firestore, or Secret Manager. `altissimo-mcp-auth` still enforces all structural URL safety rules before calling your predicate:

```python
import time
from altissimo.mcp_auth import MCPAuth


class ReloadableRelayAllowlist:
    """Exact-match Gemini relay allowlist refreshed from a database or Firestore without redeploying."""

    def __init__(self, loader, *, ttl_seconds: float = 60.0) -> None:
        self._loader = loader  # returns Iterable[str] of approved exact relay URLs
        self._ttl = ttl_seconds
        self._expires_at = 0.0
        self._urls: frozenset[str] = frozenset()

    def __call__(self, uri: str) -> bool:
        now = time.monotonic()
        if now >= self._expires_at:
            self._urls = frozenset(self._loader())
            self._expires_at = now + self._ttl
        return uri in self._urls


auth = MCPAuth.from_env(
    prefix="MCP_",
    redirect_uri_predicate=ReloadableRelayAllowlist(load_approved_gemini_relay_urls),
)
```

---

## 5. Migration Checklist (From a Hand-Rolled Stateless Provider)

1. **Upgrade `mcp` SDK:** Bump `mcp` from `2.3.x` to `mcp>=2.4,<3` first.
2. **Provision a persistent `RefreshTokenStore`:** Configure `FirestoreRefreshTokenStore` (with `roles/datastore.user` IAM role and `expireAt` TTL policy via the `gcloud`/Terraform snippets above) or implement a SQL/Redis store verified with `assert_refresh_store_contract`.
3. **Widen outer proxy / IAP bypass rules:** Match `auth.public_paths()`—specifically ensure `/oauth/*` (including `/oauth/consent`, `/oauth/start`, `/oauth/<provider>/callback`) and `/revoke` are exempted.
4. **Configure Django `sync_runner` (if applicable):** Pass `sync_runner=lambda fn: sync_to_async(fn, thread_sensitive=True)()` (or wrap ORM lookups inside async policies) so sync DB calls never leak connections across `anyio`'s worker thread pool, and use per-tool permission checks keyed on `current_identity()` if immediate revocation is needed.
5. **Plan the cutover:**
   - Expect a one-time re-sign-in / re-registration of prior hand-rolled DCR connectors (no legacy token compatibility shims are kept in `0.1.0`).
   - Expect new HKDF `email_log_id(email, signing_key)` hashes in server logs.
   - Avoid aggressive global per-IP WAF rate limits on `/token` or `/mcp` that could throttle shared Claude / ChatGPT egress IPs.
