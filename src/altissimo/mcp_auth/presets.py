"""Single-source composable redirect URI presets and strict redirect URI parsing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import ParseResult, unquote, urlparse

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass(frozen=True)
class RedirectPreset:
    """Composable set of permitted OAuth redirect URIs, prefixes, and loopback rules.

    Combine presets with the ``|`` operator, for example
    ``CLAUDE | CHATGPT | ANTIGRAVITY | LOOPBACK``.
    """

    exact_uris: tuple[str, ...] = ()
    prefixes: tuple[str, ...] = ()
    allow_loopback: bool = False

    def __or__(self, other: RedirectPreset) -> RedirectPreset:
        if not isinstance(other, RedirectPreset):
            return NotImplemented
        return RedirectPreset(
            exact_uris=tuple(dict.fromkeys((*self.exact_uris, *other.exact_uris))),
            prefixes=tuple(dict.fromkeys((*self.prefixes, *other.prefixes))),
            allow_loopback=self.allow_loopback or other.allow_loopback,
        )

    @property
    def origins(self) -> tuple[str, ...]:
        """Return unique ``scheme://netloc`` origins implied by this preset's HTTPS URLs."""
        seen: list[str] = []
        for raw in (*self.exact_uris, *self.prefixes):
            parsed = urlparse(raw)
            if parsed.scheme == "https" and parsed.netloc:
                origin = f"https://{parsed.netloc.lower()}"
                if origin not in seen:
                    seen.append(origin)
        return tuple(seen)


CLAUDE = RedirectPreset(
    exact_uris=(
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
    ),
)

CHATGPT = RedirectPreset(
    exact_uris=("https://chatgpt.com/connector_platform_oauth_redirect",),
    prefixes=("https://chatgpt.com/connector/oauth/",),
)

# Shared multi-tenant relay hosts (such as https://oauth-redirect.googleusercontent.com)
# are intentionally excluded; configure per-user relay callbacks via allowed_redirect_uris.
ANTIGRAVITY = RedirectPreset(
    exact_uris=(
        "https://antigravity.google/oauth-callback",
        "https://antigravity.google.com/oauth/callback",
    ),
)

GOOGLE = ANTIGRAVITY

LOOPBACK = RedirectPreset(allow_loopback=True)

WEB_IDES = RedirectPreset(
    exact_uris=(
        "https://www.cursor.com/agents/mcp/oauth/callback",
        "https://vscode.dev/redirect",
    ),
)

DEFAULT_REDIRECT_PRESETS = CLAUDE | CHATGPT | ANTIGRAVITY | LOOPBACK


def has_unsafe_path(path: str) -> bool:
    """Return True if ``path`` contains backslashes or dot-segments (raw or iteratively URL-encoded)."""
    current = path
    for _ in range(5):
        lowered = current.lower()
        if "\\" in current or "%2e" in lowered or "%5c" in lowered:
            return True
        if any(segment in (".", "..") for segment in current.split("/")):
            return True
        decoded = unquote(current)
        if decoded == current:
            return False
        current = decoded
    return True


def _validate_port(parsed_url: ParseResult) -> bool:
    try:
        _ = parsed_url.port
    except ValueError:
        return False
    return True


def is_loopback_http_uri(uri: str) -> bool:
    """Return True if ``uri`` is a structurally valid ``http://`` loopback callback URI."""
    if not uri or any(ord(ch) < 32 or ord(ch) == 127 for ch in uri):
        return False
    parsed = urlparse(uri)
    if parsed.scheme.lower() != "http":
        return False
    if parsed.hostname not in _LOOPBACK_HOSTS:
        return False
    if parsed.fragment or parsed.username is not None or parsed.password is not None:
        return False
    if "\\" in parsed.netloc or has_unsafe_path(parsed.path):
        return False
    return _validate_port(parsed)


def is_structurally_safe_redirect_uri(uri: str) -> bool:
    """Return True if ``uri`` satisfies structural safety rules (HTTPS or loopback HTTP only)."""
    if not uri or uri != uri.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in uri):
        return False
    parsed = urlparse(uri)
    if parsed.fragment or parsed.username is not None or parsed.password is not None:
        return False
    if "\\" in parsed.netloc or has_unsafe_path(parsed.path):
        return False
    if not _validate_port(parsed):
        return False
    scheme = parsed.scheme.lower()
    if scheme == "https" and parsed.netloc and parsed.hostname:
        return True
    return scheme == "http" and parsed.hostname in _LOOPBACK_HOSTS


def validate_redirect_uri_structure(uri: str) -> str:
    """Validate and normalize an exact redirect URI, raising ``ValueError`` if unsafe."""
    cleaned = uri.strip()
    if not is_structurally_safe_redirect_uri(cleaned):
        raise ValueError(
            f"Invalid redirect URI {uri!r}: must be a clean https:// URL (or http:// loopback) "
            "without fragments, credentials, backslashes, dot segments, or invalid ports"
        )
    parsed = urlparse(cleaned)
    base = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path}"
    return f"{base}?{parsed.query}" if parsed.query else base


def validate_redirect_prefix(prefix: str) -> str:
    """Validate a redirect URI prefix, raising ``ValueError`` if unsafe or containing a query string."""
    cleaned = prefix.strip()
    parsed = urlparse(cleaned)
    if parsed.query:
        raise ValueError(
            f"Invalid redirect prefix {prefix!r}: query strings are not allowed in prefixes "
            "(use allowed_redirect_uris for exact callback URLs)"
        )
    if not is_structurally_safe_redirect_uri(cleaned):
        raise ValueError(
            f"Invalid redirect prefix {prefix!r}: must be a clean https:// URL (or http:// loopback) "
            "without fragments, credentials, backslashes, dot segments, or invalid ports"
        )
    return cleaned


def _normalize_uri_for_match(uri: str) -> str:
    parsed = urlparse(uri)
    base = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path}"
    return f"{base}?{parsed.query}" if parsed.query else base


class RedirectPolicy:
    """Evaluates whether a redirect URI is permitted by presets, explicit allowlists, or a predicate."""

    def __init__(
        self,
        *,
        presets: RedirectPreset = DEFAULT_REDIRECT_PRESETS,
        allowed_redirect_uris: Sequence[str] = (),
        extra_redirect_prefixes: Sequence[str] = (),
        predicate: Callable[[str], bool] | None = None,
    ) -> None:
        self.presets = presets
        self.allowed_redirect_uris = tuple(validate_redirect_uri_structure(u) for u in allowed_redirect_uris)
        self.extra_redirect_prefixes = tuple(validate_redirect_prefix(p) for p in extra_redirect_prefixes)
        self._predicate = predicate
        self._exact_set = frozenset(
            _normalize_uri_for_match(u) for u in (*presets.exact_uris, *self.allowed_redirect_uris)
        )
        self._prefixes = tuple(dict.fromkeys((*presets.prefixes, *self.extra_redirect_prefixes)))

    @property
    def allowed_origins(self) -> tuple[str, ...]:
        """Return unique HTTPS origins implied by presets, exact URIs, and prefixes."""
        seen: list[str] = list(self.presets.origins)
        for raw in (*self.allowed_redirect_uris, *self.extra_redirect_prefixes):
            parsed = urlparse(raw)
            if parsed.scheme.lower() == "https" and parsed.netloc:
                origin = f"https://{parsed.netloc.lower()}"
                if origin not in seen:
                    seen.append(origin)
        return tuple(seen)

    def is_allowed(self, uri: str) -> bool:
        """Return True if ``uri`` is structurally safe and matches the configured policy."""
        if not is_structurally_safe_redirect_uri(uri):
            return False

        normalized = _normalize_uri_for_match(uri)
        if normalized in self._exact_set:
            return True

        if self.presets.allow_loopback and is_loopback_http_uri(uri):
            return True

        parsed = urlparse(uri)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        uri_path = parsed.path

        for prefix in self._prefixes:
            pref_parsed = urlparse(prefix)
            if scheme != pref_parsed.scheme.lower() or netloc != pref_parsed.netloc.lower():
                continue
            pref_path = pref_parsed.path
            if not pref_path or pref_path == "/":
                return True
            if pref_path.endswith("/"):
                if uri_path.startswith(pref_path):
                    return True
            elif uri_path == pref_path or uri_path.startswith(pref_path + "/"):
                return True

        if self._predicate is not None:
            return bool(self._predicate(uri))

        return False


def is_allowed_redirect_uri(
    uri: str,
    extra_prefixes: Sequence[str] = (),
    *,
    allowed_uris: Sequence[str] = (),
    presets: RedirectPreset = DEFAULT_REDIRECT_PRESETS,
    predicate: Callable[[str], bool] | None = None,
) -> bool:
    """Return True if ``uri`` is permitted for dynamic client registration and authorization."""
    policy = RedirectPolicy(
        presets=presets,
        allowed_redirect_uris=allowed_uris,
        extra_redirect_prefixes=extra_prefixes,
        predicate=predicate,
    )
    return policy.is_allowed(uri)
