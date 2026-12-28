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

## 4. Migration Checklist (From a Hand-Rolled Stateless Provider)

1. **Upgrade `mcp` SDK:** Bump `mcp` from `2.3.x` to `mcp>=2.4,<3` first.
2. **Provision a persistent `RefreshTokenStore`:** Configure `FirestoreRefreshTokenStore` (with `roles/datastore.user` IAM role and `expireAt` TTL policy via the `gcloud`/Terraform snippets above) or implement a SQL/Redis store verified with `assert_refresh_store_contract`.
3. **Widen outer proxy / IAP bypass rules:** Match `auth.public_paths()`—specifically ensure `/oauth/*` (including `/oauth/consent`, `/oauth/start`, `/oauth/<provider>/callback`) and `/revoke` are exempted.
4. **Configure Django `sync_runner` (if applicable):** Pass `sync_runner=lambda fn: sync_to_async(fn, thread_sensitive=True)()` (or wrap ORM lookups inside async policies) so sync DB calls never leak connections across `anyio`'s worker thread pool, and use per-tool permission checks keyed on `current_identity()` if immediate revocation is needed.
5. **Plan the cutover:**
   - Expect a one-time re-sign-in / re-registration of prior hand-rolled DCR connectors (no legacy token compatibility shims are kept in `0.1.0`).
   - Expect new HKDF `email_log_id(email, signing_key)` hashes in server logs.
   - Avoid aggressive global per-IP WAF rate limits on `/token` or `/mcp` that could throttle shared Claude / ChatGPT egress IPs.
