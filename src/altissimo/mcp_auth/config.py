"""Configuration constants, URL/TTL validators, and ``MCPAuth.from_env`` parsing."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from altissimo.mcp_auth.google import GoogleIdentityProvider
from altissimo.mcp_auth.http import MCP_PATH, is_loopback_host
from altissimo.mcp_auth.oidc import OIDCIdentityProvider
from altissimo.mcp_auth.policies import AccessPolicy, AllowEmails
from altissimo.mcp_auth.presets import DEFAULT_REDIRECT_PRESETS, RedirectPreset
from altissimo.mcp_auth.stores import (
    DEFAULT_FIRESTORE_COLLECTION,
    DEFAULT_FIRESTORE_DATABASE,
    REFRESH_REUSE_GRACE_SECONDS,
    FirestoreRefreshTokenStore,
    InMemoryRefreshTokenStore,
    RefreshTokenStore,
    StatelessRefreshTokenStore,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    import httpx

    from altissimo.mcp_auth.cimd import HostResolver
    from altissimo.mcp_auth.identity import IdentityProvider
    from altissimo.mcp_auth.server import MCPAuth
    from altissimo.mcp_auth.types import ConsentMode, EventCallback, StaticClient, SyncRunner

CONSENT_PATH = "/oauth/consent"
START_PATH = "/oauth/start"
ROOT_PRM_PATH = "/.well-known/oauth-protected-resource"

STATE_TTL_SECONDS = 600
AUTH_CODE_TTL_SECONDS = 300
DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 3600
MIN_ACCESS_TOKEN_TTL_SECONDS = 60
MAX_ACCESS_TOKEN_TTL_SECONDS = 86400
DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600
MIN_REFRESH_TOKEN_TTL_SECONDS = 300
MAX_REFRESH_TOKEN_TTL_SECONDS = 90 * 24 * 3600
MIN_REFRESH_GRACE_SECONDS = 0
MAX_REFRESH_GRACE_SECONDS = 300
DEFAULT_MAX_SESSION_DAYS = 90

MAX_CONSENT_FORM_BYTES = 65536
MAX_CLIENT_NAME_LEN = 120
MAX_DCR_REDIRECT_URIS = 10
MAX_DCR_URI_LEN = 512
MAX_DCR_SCOPE_LEN = 512
MAX_CLIENT_ID_JWT_BYTES = 4096
MAX_ACCESS_TOKEN_BYTES = 4096
MAX_AUTH_CODE_BYTES = 4096

_CONSENT_MODES: Mapping[str, ConsentMode] = {
    "always": "always",
    "auto": "auto",
    "never": "never",
}


def normalize_base_url(raw: str, *, name: str = "base_url") -> str:
    """Validate and normalize an origin-only ``base_url`` (no non-empty path, query, fragment, or credentials)."""
    cleaned = raw.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Invalid {name} {raw!r}: expected an https:// origin (or http:// loopback)")
    scheme = parsed.scheme.lower()
    if scheme != "https" and not is_loopback_host(parsed.hostname):
        raise ValueError(f"{name} must use https:// (got {raw!r}); http:// is only allowed on loopback")
    if parsed.query or parsed.fragment or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{name} must not contain query parameters, fragments, or credentials: {raw!r}")
    if parsed.path not in ("", "/"):
        raise ValueError(
            f"{name} must be an origin only without a path prefix (got {raw!r}); "
            "mount MCP and OAuth routes at root paths on the origin"
        )
    try:
        port = parsed.port
    except ValueError as err:
        raise ValueError(f"Invalid port in {name}: {raw!r}") from err

    host = parsed.hostname.lower()
    host_fmt = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{scheme}://{host_fmt}:{port}"
    return f"{scheme}://{host_fmt}"


def normalize_resource_url(raw: str) -> str:
    """Normalize an RFC 8707 resource URL (lowercase scheme/host, strip default ports and trailing slash)."""
    cleaned = raw.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Invalid resource URL: {raw!r}")
    if parsed.query or parsed.fragment or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Invalid resource URL: {raw!r}")
    try:
        port = parsed.port
    except ValueError as err:
        raise ValueError(f"Invalid port in resource URL: {raw!r}") from err

    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    host_fmt = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    origin = (
        f"{scheme}://{host_fmt}:{port}" if (port is not None and port != default_port) else f"{scheme}://{host_fmt}"
    )
    path = parsed.path.rstrip("/")
    return f"{origin}{path}"


def normalize_mcp_path(mcp_path: str) -> str:
    cleaned = mcp_path.strip()
    if not cleaned.startswith("/") or "?" in cleaned or "#" in cleaned:
        raise ValueError(f"Invalid mcp_path {mcp_path!r}: must start with '/' and have no query/fragment")
    stripped = cleaned.rstrip("/")
    return stripped or "/"


def format_resource_server_url(base_url: str, mcp_path: str) -> str:
    """Return the canonical RFC 8707 resource URL for ``base_url`` and normalized ``mcp_path``."""
    return base_url if mcp_path == "/" else f"{base_url}{mcp_path}"


def parse_csv(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.replace("\r\n", "\n").replace("\n", ",").split(",") if part.strip()]


def parse_scopes_env(raw: str | None) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return ()
    parts = [p.strip() for chunk in raw.split(",") for p in chunk.split() if p.strip()]
    return tuple(dict.fromkeys(parts))


def parse_bool_env(raw: str | None, *, default: bool, name: str) -> bool:
    if raw is None or not raw.strip():
        return default
    cleaned = raw.strip().lower()
    if cleaned in ("true", "1", "yes", "on"):
        return True
    if cleaned in ("false", "0", "no", "off"):
        return False
    raise ValueError(f"{name} must be a boolean ('true' or 'false'), got {raw!r}")


def parse_int_env(raw: str | None, *, default: int, min_val: int, max_val: int | None, name: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as err:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from err
    if value < min_val or (max_val is not None and value > max_val):
        bound = f">= {min_val}" if max_val is None else f"between {min_val} and {max_val}"
        raise ValueError(f"{name} must be {bound}, got {value}")
    return value


def validate_int_bound(value: int, *, min_val: int, max_val: int | None, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < min_val or (max_val is not None and value > max_val):
        bound = f">= {min_val}" if max_val is None else f"between {min_val} and {max_val}"
        raise ValueError(f"{name} must be {bound}, got {value}")
    return value


def build_mcp_auth_from_env(
    cls: type[MCPAuth],
    prefix: str = "MCP_",
    *,
    base_url: str | None = None,
    env: Mapping[str, str] | None = None,
    server_name: str | None = None,
    scopes: Sequence[str] | None = None,
    required_scopes: Sequence[str] | None = None,
    default_firestore_collection: str = DEFAULT_FIRESTORE_COLLECTION,
    identity_provider: IdentityProvider | None = None,
    google_enforce_hd_for_domains: Sequence[str] | None = None,
    policy: AccessPolicy | None = None,
    refresh_store: RefreshTokenStore | None = None,
    static_clients: Sequence[StaticClient] = (),
    redirect_presets: RedirectPreset = DEFAULT_REDIRECT_PRESETS,
    redirect_uri_predicate: Callable[[str], bool] | None = None,
    on_event: EventCallback | None = None,
    sync_runner: SyncRunner | None = None,
    allow_ephemeral_refresh_store: bool = False,
    allow_unconsented_dynamic_clients: bool = False,
    allow_stateless_public_refresh: bool = False,
    cookie_prefix: str = "mcp_auth",
    mcp_path: str = MCP_PATH,
    cimd_resolver: HostResolver | None = None,
    cimd_transport: httpx.AsyncBaseTransport | None = None,
    cimd_clock: Callable[[], float] | None = None,
    clock: Callable[[], float] | None = None,
    error_page_support_text: str | None = None,
) -> MCPAuth:
    source = os.environ if env is None else env

    def var(suffix: str) -> str:
        return f"{prefix}{suffix}"

    missing: list[str] = []

    raw_base = base_url if base_url is not None else source.get(var("BASE_URL"), "")
    if not raw_base or not raw_base.strip():
        missing.append(var("BASE_URL"))

    raw_key = source.get(var("SIGNING_KEY"), "").strip()
    raw_keys = source.get(var("SIGNING_KEYS"), "").strip()
    if raw_key and raw_keys:
        raise ValueError(f"Set either {var('SIGNING_KEY')} or {var('SIGNING_KEYS')}, not both simultaneously.")
    if not raw_key and not raw_keys:
        missing.append(var("SIGNING_KEY"))
        signing_keys: list[str] = []
    elif raw_keys:
        signing_keys = parse_csv(raw_keys)
        if not signing_keys:
            missing.append(var("SIGNING_KEYS"))
    else:
        signing_keys = [raw_key]

    provider_kind = ""
    raw_google_json = ""
    google_id = ""
    google_secret = ""
    oidc_issuer = ""
    oidc_id = ""
    oidc_secret = ""
    if identity_provider is None:
        provider_kind = source.get(var("IDENTITY_PROVIDER"), "").strip().lower() or "google"
        if provider_kind == "google":
            raw_google_json = source.get(var("GOOGLE_CLIENT_SECRET_JSON"), "").strip()
            google_id = source.get(var("GOOGLE_CLIENT_ID"), "").strip()
            google_secret = source.get(var("GOOGLE_CLIENT_SECRET"), "").strip()
            if raw_google_json and (google_id or google_secret):
                raise ValueError(
                    f"{var('GOOGLE_CLIENT_SECRET_JSON')} is mutually exclusive with "
                    f"{var('GOOGLE_CLIENT_ID')} / {var('GOOGLE_CLIENT_SECRET')}."
                )
            if not raw_google_json:
                if not google_id:
                    missing.append(var("GOOGLE_CLIENT_ID"))
                if not google_secret:
                    missing.append(var("GOOGLE_CLIENT_SECRET"))
        elif provider_kind == "oidc":
            oidc_issuer = source.get(var("OIDC_ISSUER_URL"), "").strip()
            oidc_id = source.get(var("OIDC_CLIENT_ID"), "").strip()
            oidc_secret = source.get(var("OIDC_CLIENT_SECRET"), "").strip()
            if not oidc_issuer:
                missing.append(var("OIDC_ISSUER_URL"))
            if not oidc_id:
                missing.append(var("OIDC_CLIENT_ID"))
            if not oidc_secret:
                missing.append(var("OIDC_CLIENT_SECRET"))
        else:
            raise ValueError(f"Invalid {var('IDENTITY_PROVIDER')} {provider_kind!r}: expected 'google' or 'oidc'.")

    allowed_emails: list[str] = []
    if policy is None:
        allowed_emails = parse_csv(source.get(var("ALLOWED_EMAILS")))
        if not allowed_emails:
            missing.append(var("ALLOWED_EMAILS"))

    if missing:
        raise ValueError(
            "Missing required MCP auth configuration: " + ", ".join(missing) + ". Set these environment variables."
        )

    normalized_base = normalize_base_url(raw_base, name=var("BASE_URL"))

    resolved_provider: IdentityProvider
    if identity_provider is not None:
        resolved_provider = identity_provider
    elif provider_kind == "google":
        enforce_hd = (
            tuple(google_enforce_hd_for_domains)
            if google_enforce_hd_for_domains is not None
            else tuple(parse_csv(source.get(var("GOOGLE_ENFORCE_HD_DOMAINS"))))
        )
        if raw_google_json:
            resolved_provider = GoogleIdentityProvider.from_client_secret_json(
                raw_google_json,
                enforce_hd_for_domains=enforce_hd,
            )
        else:
            resolved_provider = GoogleIdentityProvider(
                client_id=google_id,
                client_secret=google_secret,
                enforce_hd_for_domains=enforce_hd,
            )
    else:
        resolved_provider = OIDCIdentityProvider(
            issuer_url=oidc_issuer,
            client_id=oidc_id,
            client_secret=oidc_secret,
        )

    resolved_policy: AccessPolicy = (
        policy
        if policy is not None
        else AllowEmails(allowed_emails, allowed_subs=parse_csv(source.get(var("ALLOWED_SUBS"))))
    )

    resolved_server_name = (
        server_name if server_name is not None else (source.get(var("SERVER_NAME"), "").strip() or "MCP Server")
    )
    resolved_scopes = tuple(scopes) if scopes is not None else parse_scopes_env(source.get(var("SCOPES")))

    raw_consent = source.get(var("CONSENT_SCREEN"), "").strip().lower() or "always"
    consent_mode = _CONSENT_MODES.get(raw_consent)
    if consent_mode is None:
        raise ValueError(f"Invalid {var('CONSENT_SCREEN')} {raw_consent!r}: expected 'always', 'auto', or 'never'.")

    access_ttl = parse_int_env(
        source.get(var("ACCESS_TOKEN_TTL")),
        default=DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
        min_val=MIN_ACCESS_TOKEN_TTL_SECONDS,
        max_val=MAX_ACCESS_TOKEN_TTL_SECONDS,
        name=var("ACCESS_TOKEN_TTL"),
    )
    refresh_ttl = parse_int_env(
        source.get(var("REFRESH_TOKEN_TTL")),
        default=DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
        min_val=MIN_REFRESH_TOKEN_TTL_SECONDS,
        max_val=MAX_REFRESH_TOKEN_TTL_SECONDS,
        name=var("REFRESH_TOKEN_TTL"),
    )
    grace_seconds = parse_int_env(
        source.get(var("REFRESH_GRACE_SECONDS")),
        default=REFRESH_REUSE_GRACE_SECONDS,
        min_val=MIN_REFRESH_GRACE_SECONDS,
        max_val=MAX_REFRESH_GRACE_SECONDS,
        name=var("REFRESH_GRACE_SECONDS"),
    )
    max_days = parse_int_env(
        source.get(var("MAX_SESSION_DAYS")),
        default=DEFAULT_MAX_SESSION_DAYS,
        min_val=1,
        max_val=None,
        name=var("MAX_SESSION_DAYS"),
    )

    cimd_enabled = parse_bool_env(source.get(var("CIMD")), default=True, name=var("CIMD"))
    dcr_enabled = parse_bool_env(source.get(var("DCR")), default=True, name=var("DCR"))
    cimd_allowed_hosts = parse_csv(source.get(var("CIMD_ALLOWED_HOSTS")))
    allowed_redirect_uris = parse_csv(source.get(var("ALLOWED_REDIRECT_URIS")))
    extra_redirect_prefixes = parse_csv(source.get(var("EXTRA_REDIRECT_PREFIXES")))

    resolved_store: RefreshTokenStore | None = refresh_store
    if resolved_store is None:
        on_cloud_run = bool(source.get("K_SERVICE", "").strip())
        is_https = urlparse(normalized_base).scheme == "https"
        raw_store = source.get(var("REFRESH_STORE"), "").strip().lower()
        if not raw_store:
            if is_https or on_cloud_run:
                raise ValueError(
                    f"{var('REFRESH_STORE')} must be set explicitly for HTTPS or Cloud Run deployments "
                    "(expected 'firestore' or 'stateless')."
                )
            raw_store = "memory"

        if raw_store == "memory":
            if on_cloud_run and not allow_ephemeral_refresh_store:
                raise ValueError(
                    f"{var('REFRESH_STORE')}=memory is not permitted when K_SERVICE is set without "
                    "allow_ephemeral_refresh_store=True; use 'firestore' or 'stateless'."
                )
            resolved_store = InMemoryRefreshTokenStore(clock=clock, reuse_grace_seconds=grace_seconds)
        elif raw_store == "firestore":
            fs_project = (
                source.get(var("FIRESTORE_PROJECT"), "").strip() or source.get("GOOGLE_CLOUD_PROJECT", "").strip()
            )
            if not fs_project:
                raise ValueError(
                    f"{var('REFRESH_STORE')}=firestore requires {var('FIRESTORE_PROJECT')} "
                    "(or GOOGLE_CLOUD_PROJECT) to be set."
                )
            fs_database = source.get(var("FIRESTORE_DATABASE"), "").strip() or DEFAULT_FIRESTORE_DATABASE
            fs_collection = source.get(var("FIRESTORE_COLLECTION"), "").strip() or default_firestore_collection
            resolved_store = FirestoreRefreshTokenStore(
                project_id=fs_project,
                database=fs_database,
                collection=fs_collection,
                clock=clock,
                reuse_grace_seconds=grace_seconds,
            )
        elif raw_store == "stateless":
            resolved_store = StatelessRefreshTokenStore(allow_stateless_public_refresh=allow_stateless_public_refresh)
        else:
            raise ValueError(
                f"Invalid {var('REFRESH_STORE')} {raw_store!r}: expected 'memory', 'firestore', or 'stateless'."
            )

    return cls(
        base_url=normalized_base,
        signing_keys=signing_keys,
        identity_provider=resolved_provider,
        policy=resolved_policy,
        refresh_store=resolved_store,
        server_name=resolved_server_name,
        scopes=resolved_scopes,
        required_scopes=required_scopes,
        mcp_path=mcp_path,
        consent_screen=consent_mode,
        allow_unconsented_dynamic_clients=allow_unconsented_dynamic_clients,
        allow_ephemeral_refresh_store=allow_ephemeral_refresh_store,
        cookie_prefix=cookie_prefix,
        redirect_presets=redirect_presets,
        allowed_redirect_uris=allowed_redirect_uris,
        extra_redirect_prefixes=extra_redirect_prefixes,
        redirect_uri_predicate=redirect_uri_predicate,
        static_clients=static_clients,
        cimd_enabled=cimd_enabled,
        dcr_enabled=dcr_enabled,
        cimd_allowed_hosts=cimd_allowed_hosts,
        cimd_resolver=cimd_resolver,
        cimd_transport=cimd_transport,
        cimd_clock=cimd_clock,
        access_token_ttl=access_ttl,
        refresh_token_ttl=refresh_ttl,
        refresh_grace_seconds=grace_seconds,
        max_session_days=max_days,
        sync_runner=sync_runner,
        on_event=on_event,
        error_page_support_text=error_page_support_text,
        clock=clock,
    )
