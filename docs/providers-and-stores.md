# Custom Providers, Generic OIDC & SQL Refresh Token Stores

## 1. Custom Non-OIDC Provider Example (GitHub OAuth2)

Implement the `IdentityProvider` protocol in a standalone class with zero library edits and without installing `[google]`:

```python
from urllib.parse import urlencode
import httpx
from altissimo.mcp_auth import Identity, IdentityVerificationError


class GitHubIdentityProvider:
    def __init__(self, *, client_id: str, client_secret: str) -> None:
        self._client_id = client_id
        self._client_secret = client_secret

    @property
    def name(self) -> str:
        # Callback URL becomes <base_url>/oauth/github/callback
        return "github"

    async def build_authorize_url(
        self,
        *,
        state: str,
        redirect_uri: str,
        code_challenge: str | None = None,
        nonce: str | None = None,
    ) -> str:
        params = {
            "client_id": self._client_id,
            "redirect_uri": redirect_uri,
            "scope": "read:user user:email",
            "state": state,
        }
        return f"https://github.com/login/oauth/authorize?{urlencode(params)}"

    async def exchange_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
        nonce: str | None = None,
    ) -> Identity:
        async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=15.0) as http:
            token_resp = await http.post(
                "https://github.com/login/oauth/access_token",
                data={
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                    "code": code,
                    "redirect_uri": redirect_uri,
                },
                headers={"Accept": "application/json"},
            )
            if token_resp.status_code != 200 or "access_token" not in token_resp.json():
                raise IdentityVerificationError("GitHub token exchange failed")
            headers = {"Authorization": f"Bearer {token_resp.json()['access_token']}", "Accept": "application/json"}
            user = (await http.get("https://api.github.com/user", headers=headers)).json()
            emails = (await http.get("https://api.github.com/user/emails", headers=headers)).json()

        primary = next((e for e in emails if e.get("primary") and e.get("verified")), None)
        return Identity(
            provider=self.name,
            subject=str(user["id"]),
            email=primary["email"] if primary else None,
            email_verified=primary is not None,
            name=user.get("name") or user.get("login"),
        )
```

Verify your implementation with `assert_identity_provider_contract` from `altissimo.mcp_auth.testing`.

---

## 2. Generic OIDC Providers (Okta, Auth0, Entra ID, Cognito, Keycloak)

```python
from altissimo.mcp_auth import AllowDomains, MCPAuth, OIDCIdentityProvider

auth = MCPAuth(
    base_url="https://mcp.example.com",
    signing_keys=SIGNING_KEY,
    identity_provider=OIDCIdentityProvider(
        issuer_url="https://your-org.okta.com/oauth2/default",
        client_id=OKTA_CLIENT_ID,
        client_secret=OKTA_CLIENT_SECRET,
    ),
    policy=AllowDomains(["example.com"], require_matching_hd=False),
    refresh_store=my_refresh_store,
)
```

### Important: Microsoft Entra ID & Non-Google OIDC Policies

`OIDCIdentityProvider` maps a missing or non-boolean `email_verified` claim to `Identity.email_verified = False` and **never** defaults it to `True`. In addition, non-Google IdPs do not emit Google's `hd` (hosted domain) claim, so `Identity.domain` is `None`.

As a result, the default strict built-in policies (`AllowAll()`, `AllowEmails(...)`, and `AllowDomains(..., require_matching_hd=True)`) will reject Entra ID or non-Google OIDC users unless configured for your IdP:

- **Non-Google OIDC that emits `email_verified: true`** (Okta, Auth0, Keycloak, Cognito): pass `AllowDomains(["example.com"], require_matching_hd=False)`.
- **Microsoft Entra ID** (often omits `email_verified` and lets admins edit `email` / `preferred_username`): pin immutable tenant and object IDs (`tid` + `oid`) via `CallablePolicy`, or pin immutable `subject` IDs via `AllowEmails(..., allowed_subs=[...], require_verified_email=False)`:

```python
from altissimo.mcp_auth import CallablePolicy, Identity

ALLOWED_TENANT_ID = "00000000-0000-0000-0000-000000000000"
ALLOWED_OBJECT_IDS = frozenset({"11111111-1111-1111-1111-111111111111"})


def allow_entra_users(ident: Identity) -> bool:
    return ident.claims.get("tid") == ALLOWED_TENANT_ID and ident.claims.get("oid") in ALLOWED_OBJECT_IDS


policy = CallablePolicy(allow_entra_users)
```

### Writing `CallablePolicy` & `PolicyDecision.reason`

`PolicyDecision.reason` is **user-facing text sent to the OAuth client**—not an internal log message:

- On **sign-in**, it is sent as `error_description` on the `error=access_denied` redirect back to the client.
- On **refresh**, it is returned as `error_description` on the `error=invalid_grant` token response.

MCP clients may display `error_description` directly to the person signing in. Never put internal table names, account IDs, lookup failures, or admin notes in `reason`; log internal details on your server (using `email_log_id` instead of raw emails) and return a safe, generic message (or `reason=None` to use the server's default):

```python
import logging
from altissimo.mcp_auth import CallablePolicy, Identity, PolicyDecision, email_log_id

logger = logging.getLogger("myapp.mcp")


def check_workspace_user(ident: Identity) -> PolicyDecision:
    user = lookup_user_by_subject_or_email(ident.subject, ident.email)
    if user is None:
        logger.info("MCP sign-in denied: no account record for email_hash=%s", email_log_id(ident.email, SIGNING_KEY))
        return PolicyDecision(allowed=False, reason="This account is not authorized for this server.")
    if not user.is_active:
        logger.info("MCP sign-in denied: account disabled for user_id=%s", user.id)
        return PolicyDecision(allowed=False, reason="This account is not authorized for this server.")
    return PolicyDecision(allowed=True, extra_claims={"roles": list(user.roles)})


policy = CallablePolicy(check_workspace_user)
```

### Email Reassignment Note

Applications that key internal users by verified `Identity.email` trust their upstream IdP not to reassign email addresses across people. Where feasible, record `Identity.subject` on first sign-in and resolve returning users by `Identity.subject` first.

Keep `PolicyDecision.extra_claims` small (roles or short flags—never large permission lists); encoded access-token JWTs are capped at 4,096 bytes.

---

## 3. Custom SQL / Django `RefreshTokenStore` Example

`RefreshTokenStore` is async-only so any backend (PostgreSQL, MySQL, Redis) can execute atomic rotations without adding SQL/ORM runtime dependencies to `altissimo-mcp-auth`.

```python
import hmac
import time
from asgiref.sync import sync_to_async
from django.db import DatabaseError, IntegrityError, transaction
from altissimo.mcp_auth import FamilyAlreadyExistsError, RefreshRotateResult, RefreshTokenStoreError

# Django model: RefreshFamily(family_id PK, client_id, current_jti, previous_jti,
#                              rotated_at, expires_at, revoked)


class DjangoRefreshTokenStore:
    def __init__(self, *, reuse_grace_seconds: int = 60, clock=time.time) -> None:
        if not 0 <= reuse_grace_seconds <= 300:
            raise ValueError("reuse_grace_seconds must be between 0 and 300")
        self._grace = reuse_grace_seconds
        self._clock = clock

    @property
    def reuse_grace_seconds(self) -> int:
        return self._grace

    async def create_family(self, *, family_id: str, client_id: str, jti: str, expires_at: int) -> None:
        def _create() -> None:
            try:
                RefreshFamily.objects.create(
                    family_id=family_id, client_id=client_id, current_jti=jti, expires_at=expires_at, revoked=False
                )
            except IntegrityError as err:
                raise FamilyAlreadyExistsError("Refresh token family already exists") from err
            except DatabaseError as err:
                raise RefreshTokenStoreError("Database error creating refresh token family") from err

        await sync_to_async(_create, thread_sensitive=True)()

    async def rotate_family(
        self, *, family_id: str, client_id: str, presented_jti: str, new_jti: str, expires_at: int
    ) -> RefreshRotateResult:
        def _rotate() -> RefreshRotateResult:
            now = self._clock()
            try:
                with transaction.atomic():
                    rec = RefreshFamily.objects.select_for_update().filter(family_id=family_id).first()
                    if rec is None or now >= rec.expires_at:
                        return RefreshRotateResult("unknown")
                    if rec.revoked:
                        return RefreshRotateResult("reused")
                    if rec.client_id != client_id:
                        rec.revoked = True
                        rec.save(update_fields=["revoked"])
                        return RefreshRotateResult("reused")
                    if hmac.compare_digest(rec.current_jti, presented_jti):
                        rec.previous_jti = rec.current_jti
                        rec.current_jti = new_jti
                        rec.rotated_at = now
                        rec.expires_at = expires_at
                        rec.save(update_fields=["previous_jti", "current_jti", "rotated_at", "expires_at"])
                        return RefreshRotateResult("ok", active_jti=new_jti)
                    if (
                        rec.previous_jti
                        and rec.rotated_at is not None
                        and hmac.compare_digest(rec.previous_jti, presented_jti)
                        and now <= rec.rotated_at + self._grace
                    ):
                        return RefreshRotateResult("ok", active_jti=rec.current_jti)
                    rec.revoked = True
                    rec.save(update_fields=["revoked"])
                    return RefreshRotateResult("reused")
            except DatabaseError as err:
                raise RefreshTokenStoreError("Database error rotating refresh token family") from err

        return await sync_to_async(_rotate, thread_sensitive=True)()

    async def revoke_family(self, *, family_id: str) -> None:
        def _revoke() -> None:
            try:
                RefreshFamily.objects.filter(family_id=family_id).update(revoked=True)
            except DatabaseError as err:
                raise RefreshTokenStoreError("Database error revoking refresh token family") from err

        await sync_to_async(_revoke, thread_sensitive=True)()
```

Validate your custom store in pytest using `await assert_refresh_store_contract(...)` from `altissimo.mcp_auth.testing`.
