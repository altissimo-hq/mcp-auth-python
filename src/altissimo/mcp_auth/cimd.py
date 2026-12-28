"""Client ID Metadata Document (CIMD) validation, SSRF-guarded DNS-pinning fetch, and caching."""

from __future__ import annotations

import inspect
import ipaddress
import json
import logging
import re
import socket
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import anyio
import httpx
from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull
from pydantic import AnyUrl, PrivateAttr

from altissimo.mcp_auth.presets import has_unsafe_path, is_loopback_http_uri

logger = logging.getLogger("altissimo.mcp_auth")

HostResolver = Callable[[str], Sequence[str] | Awaitable[Sequence[str]]]

_MAX_CIMD_URL_LENGTH = 512
_MAX_CIMD_BODY_BYTES = 64 * 1024
_CIMD_TIMEOUT_SECONDS = 5.0
_CIMD_CACHE_MIN_TTL_SECONDS = 60
_CIMD_CACHE_DEFAULT_TTL_SECONDS = 300
_CIMD_CACHE_MAX_TTL_SECONDS = 3600
_CIMD_FAILURE_TTL_SECONDS = 60
_CIMD_CACHE_MAX_ENTRIES = 256
_CIMD_MAX_CONCURRENT_FETCHES = 16
_CIMD_SUPPORTED_GRANT_TYPES = frozenset({"authorization_code", "refresh_token"})
_CIMD_SUPPORTED_RESPONSE_TYPES = frozenset({"code"})
_CIMD_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def validate_cimd_allowed_host(raw: str, *, name: str = "cimd_allowed_hosts") -> str:
    """Validate a hostname entry for ``cimd_allowed_hosts``."""
    host = raw.strip().lower()
    if not host or len(host) > 253 or not _CIMD_HOSTNAME_RE.match(host):
        raise ValueError(f"Invalid hostname in {name}: {raw!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise ValueError(f"IP literals are not allowed in {name}: {raw!r}")


def _is_public_routable_ip(raw: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.is_site_local:
            return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved and not ip.is_unspecified


def validate_cimd_client_id(
    client_id: str,
    *,
    allowed_hosts: frozenset[str] = frozenset(),
) -> tuple[str, str]:
    """Validate a CIMD client ID URL and return ``(hostname, path_and_query)``.

    Raises:
        ValueError: if the URL violates CIMD format, SSRF host rules, or ``allowed_hosts``.
    """
    if not client_id or len(client_id) > _MAX_CIMD_URL_LENGTH:
        raise ValueError("url_too_long")
    if client_id != client_id.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in client_id):
        raise ValueError("invalid_url_characters")
    if "#" in client_id:
        raise ValueError("fragment_not_allowed")

    parsed = urlparse(client_id)
    if parsed.scheme != "https":
        raise ValueError("https_required")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("userinfo_not_allowed")
    if ":" in parsed.netloc:
        raise ValueError("non_default_port_or_ip_literal")

    hostname = parsed.netloc.lower()
    if not hostname or len(hostname) > 253 or not _CIMD_HOSTNAME_RE.match(hostname):
        raise ValueError("invalid_hostname")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError("ip_literal_not_allowed")

    if not parsed.path or parsed.path == "/" or has_unsafe_path(parsed.path):
        raise ValueError("invalid_path")

    if allowed_hosts and hostname not in allowed_hosts:
        raise ValueError("host_not_allowed")

    path_and_query = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
    return hostname, path_and_query


def _parse_cache_control_ttl(header_value: str | None) -> int:
    if not header_value:
        return _CIMD_CACHE_DEFAULT_TTL_SECONDS
    max_age: int | None = None
    for part in header_value.split(","):
        directive = part.strip().lower()
        if directive == "no-store":
            return _CIMD_CACHE_MIN_TTL_SECONDS
        if directive.startswith("max-age="):
            raw_val = directive.split("=", 1)[1].strip().strip('"')
            if raw_val.isdigit():
                max_age = int(raw_val)
    if max_age is None:
        return _CIMD_CACHE_DEFAULT_TTL_SECONDS
    return max(_CIMD_CACHE_MIN_TTL_SECONDS, min(_CIMD_CACHE_MAX_TTL_SECONDS, max_age))


@dataclass(frozen=True)
class CIMDDocument:
    """Validated Client ID Metadata Document fields."""

    client_id: str
    host: str
    client_name: str
    redirect_uris: tuple[str, ...]
    grant_types: tuple[str, ...]
    response_types: tuple[str, ...]


@dataclass(frozen=True)
class _CIMDCacheEntry:
    document: CIMDDocument | None
    expires_at: float


def _validate_cimd_document(raw: Any, *, expected_client_id: str, host: str) -> tuple[CIMDDocument | None, str | None]:
    if not isinstance(raw, dict):
        return None, "not_json_object"
    if raw.get("client_id") != expected_client_id:
        return None, "client_id_mismatch"
    client_name = raw.get("client_name")
    if not isinstance(client_name, str) or not client_name.strip():
        return None, "missing_client_name"
    raw_uris = raw.get("redirect_uris")
    if (
        not isinstance(raw_uris, list)
        or not raw_uris
        or not all(isinstance(u, str) and bool(u.strip()) for u in raw_uris)
    ):
        return None, "invalid_redirect_uris"

    auth_method = raw.get("token_endpoint_auth_method")
    raw_auth_methods = raw.get("token_endpoint_auth_methods_supported")
    if raw_auth_methods is not None and (
        not isinstance(raw_auth_methods, list) or not all(isinstance(m, str) for m in raw_auth_methods)
    ):
        return None, "invalid_auth_methods"

    # Accept public CIMD clients declaring "none" directly or in token_endpoint_auth_methods_supported;
    # reject confidential-only CIMD clients that cannot authenticate as public clients.
    supports_none = (
        auth_method is None
        or auth_method == "none"
        or (isinstance(raw_auth_methods, list) and "none" in raw_auth_methods)
    )
    if not supports_none:
        return None, "unsupported_auth_method"
    if (
        auth_method is None
        and raw.get("jwks_uri") is not None
        and (not isinstance(raw_auth_methods, list) or "none" not in raw_auth_methods)
    ):
        return None, "unsupported_jwks_uri"

    raw_grants = raw.get("grant_types")
    if raw_grants is None:
        raw_grants = ["authorization_code", "refresh_token"]
    if not isinstance(raw_grants, list) or not all(isinstance(g, str) for g in raw_grants):
        return None, "invalid_grant_types"
    grant_types = tuple(g for g in dict.fromkeys(raw_grants) if g in _CIMD_SUPPORTED_GRANT_TYPES)
    if "authorization_code" not in grant_types:
        return None, "unsupported_grant_types"

    raw_responses = raw.get("response_types")
    if raw_responses is None:
        raw_responses = ["code"]
    if not isinstance(raw_responses, list) or not all(isinstance(r, str) for r in raw_responses):
        return None, "invalid_response_types"
    response_types = tuple(r for r in dict.fromkeys(raw_responses) if r in _CIMD_SUPPORTED_RESPONSE_TYPES)
    if "code" not in response_types:
        return None, "unsupported_response_types"

    return (
        CIMDDocument(
            client_id=expected_client_id,
            host=host,
            client_name=client_name.strip(),
            redirect_uris=tuple(raw_uris),
            grant_types=grant_types,
            response_types=response_types,
        ),
        None,
    )


async def _default_resolve_host(host: str) -> list[str]:
    infos = await anyio.to_thread.run_sync(
        socket.getaddrinfo,
        host,
        443,
        socket.AF_UNSPEC,
        socket.SOCK_STREAM,
    )
    addresses: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in addresses:
            addresses.append(addr)
    return addresses


class CIMDMetadataFetcher:
    """SSRF-guarded, DNS-pinning fetcher and bounded cache for CIMD documents."""

    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str] = frozenset(),
        resolver: HostResolver | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        max_cache_entries: int = _CIMD_CACHE_MAX_ENTRIES,
        max_concurrent_fetches: int = _CIMD_MAX_CONCURRENT_FETCHES,
    ) -> None:
        self.allowed_hosts = allowed_hosts
        self._resolver = resolver or _default_resolve_host
        self._transport = transport
        self._clock = clock or time.monotonic
        self._max_cache_entries = max(1, max_cache_entries)
        self._cache: OrderedDict[str, _CIMDCacheEntry] = OrderedDict()
        self._semaphore = anyio.Semaphore(max(1, max_concurrent_fetches))
        self._in_flight: dict[str, tuple[anyio.Event, list[CIMDDocument | None]]] = {}

    def _cache_get(self, client_id: str) -> tuple[bool, CIMDDocument | None]:
        entry = self._cache.get(client_id)
        if entry is None:
            return False, None
        if self._clock() >= entry.expires_at:
            self._cache.pop(client_id, None)
            return False, None
        self._cache.move_to_end(client_id)
        return True, entry.document

    def _cache_set(self, client_id: str, document: CIMDDocument | None, ttl_seconds: int) -> None:
        if client_id in self._cache:
            self._cache.pop(client_id)
        while len(self._cache) >= self._max_cache_entries:
            self._cache.popitem(last=False)
        self._cache[client_id] = _CIMDCacheEntry(document=document, expires_at=self._clock() + ttl_seconds)

    async def _resolve(self, host: str) -> list[str]:
        result = self._resolver(host)
        if inspect.isawaitable(result):
            resolved = await result
        else:
            resolved = result
        return list(resolved)

    async def fetch(self, client_id: str) -> CIMDDocument | None:
        """Fetch, validate, and cache a CIMD document, returning ``None`` on any rejection."""
        try:
            hostname, path_and_query = validate_cimd_client_id(client_id, allowed_hosts=self.allowed_hosts)
        except ValueError as err:
            try:
                safe_host = urlparse(client_id).hostname or "<invalid>"
            except ValueError:
                safe_host = "<invalid>"
            logger.warning("Rejected CIMD client_id for host=%r reason=%s", safe_host, err)
            return None

        hit, cached_doc = self._cache_get(client_id)
        if hit:
            return cached_doc

        existing = self._in_flight.get(client_id)
        if existing is not None:
            event, result_box = existing
            await event.wait()
            return result_box[0] if result_box else None

        event = anyio.Event()
        result_box: list[CIMDDocument | None] = []
        self._in_flight[client_id] = (event, result_box)
        try:
            async with self._semaphore:
                hit, cached_doc = self._cache_get(client_id)
                if hit:
                    doc = cached_doc
                else:
                    doc = await self._fetch_uncached(client_id, hostname=hostname, path_and_query=path_and_query)
            result_box.append(doc)
            return doc
        finally:
            self._in_flight.pop(client_id, None)
            event.set()

    async def _fetch_uncached(
        self,
        client_id: str,
        *,
        hostname: str,
        path_and_query: str,
    ) -> CIMDDocument | None:
        try:
            addresses = await self._resolve(hostname)
        except Exception:  # never leak resolver error internals
            logger.warning("Rejected CIMD metadata for host=%s reason=dns_resolution_failed", hostname)
            return None

        if not addresses or not all(_is_public_routable_ip(addr) for addr in addresses):
            logger.warning("Rejected CIMD metadata for host=%s reason=ssrf_non_global_address", hostname)
            self._cache_set(client_id, None, _CIMD_FAILURE_TTL_SECONDS)
            return None

        # Connect directly to validated IPs while preserving Host and TLS SNI to prevent DNS rebinding.
        body_chunks: list[bytes] = []
        cache_control: str | None = None
        last_transport_reason: str | None = None
        fetched = False
        for raw_addr in addresses:
            pinned_ip = ipaddress.ip_address(raw_addr)
            if isinstance(pinned_ip, ipaddress.IPv6Address) and pinned_ip.ipv4_mapped is not None:
                pinned_ip = pinned_ip.ipv4_mapped
            pinned_host = f"[{pinned_ip}]" if pinned_ip.version == 6 else str(pinned_ip)
            pinned_url = f"https://{pinned_host}{path_and_query}"
            body_chunks = []
            cache_control = None
            try:
                with anyio.fail_after(_CIMD_TIMEOUT_SECONDS):
                    async with httpx.AsyncClient(
                        transport=self._transport,
                        follow_redirects=False,
                        trust_env=False,
                        timeout=httpx.Timeout(_CIMD_TIMEOUT_SECONDS),
                    ) as http:
                        req = http.build_request(
                            "GET",
                            pinned_url,
                            headers={
                                "Host": hostname,
                                "Accept": "application/json",
                                "Accept-Encoding": "identity",
                            },
                            extensions={"sni_hostname": hostname},
                        )
                        async with http.stream(
                            req.method,
                            req.url,
                            headers=req.headers,
                            extensions=req.extensions,
                        ) as resp:
                            if 300 <= resp.status_code < 400:
                                logger.warning(
                                    "Rejected CIMD metadata for host=%s reason=redirect_not_allowed", hostname
                                )
                                self._cache_set(client_id, None, _CIMD_FAILURE_TTL_SECONDS)
                                return None
                            if resp.status_code != 200:
                                logger.warning(
                                    "Rejected CIMD metadata for host=%s reason=http_%d",
                                    hostname,
                                    resp.status_code,
                                )
                                self._cache_set(client_id, None, _CIMD_FAILURE_TTL_SECONDS)
                                return None
                            content_encoding = resp.headers.get("content-encoding", "").strip().lower()
                            if content_encoding and content_encoding != "identity":
                                logger.warning(
                                    "Rejected CIMD metadata for host=%s reason=unsupported_content_encoding",
                                    hostname,
                                )
                                self._cache_set(client_id, None, _CIMD_FAILURE_TTL_SECONDS)
                                return None
                            content_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                            if content_type != "application/json" and not content_type.endswith("+json"):
                                logger.warning(
                                    "Rejected CIMD metadata for host=%s reason=non_json_content_type", hostname
                                )
                                self._cache_set(client_id, None, _CIMD_FAILURE_TTL_SECONDS)
                                return None
                            cache_control = resp.headers.get("cache-control")
                            total = 0
                            # Stream raw wire bytes so compressed bodies cannot expand past the cap.
                            stream_iter = resp.aiter_bytes() if resp.is_stream_consumed else resp.aiter_raw()
                            async for chunk in stream_iter:
                                total += len(chunk)
                                if total > _MAX_CIMD_BODY_BYTES:
                                    logger.warning("Rejected CIMD metadata for host=%s reason=body_too_large", hostname)
                                    self._cache_set(client_id, None, _CIMD_FAILURE_TTL_SECONDS)
                                    return None
                                body_chunks.append(chunk)
                fetched = True
                break
            except (TimeoutError, httpx.TimeoutException):
                last_transport_reason = "timeout"
            except httpx.HTTPError:
                last_transport_reason = "fetch_failed"

        if not fetched:
            logger.warning(
                "Rejected CIMD metadata for host=%s reason=%s",
                hostname,
                last_transport_reason or "fetch_failed",
            )
            return None

        # Never log the response body: it is untrusted remote content.
        try:
            parsed_body = json.loads(b"".join(body_chunks).decode("utf-8"))
        except (ValueError, RecursionError):
            logger.warning("Rejected CIMD metadata for host=%s reason=invalid_json", hostname)
            self._cache_set(client_id, None, _CIMD_FAILURE_TTL_SECONDS)
            return None

        doc, error_reason = _validate_cimd_document(parsed_body, expected_client_id=client_id, host=hostname)
        if doc is None:
            logger.warning("Rejected CIMD metadata for host=%s reason=%s", hostname, error_reason)
            self._cache_set(client_id, None, _CIMD_FAILURE_TTL_SECONDS)
            return None

        ttl = _parse_cache_control_ttl(cache_control)
        self._cache_set(client_id, doc, ttl)
        logger.info("Accepted CIMD metadata for host=%s ttl=%ds", hostname, ttl)
        return doc


class CIMDClientInformation(OAuthClientInformationFull):
    """Public OAuth client loaded from a CIMD document with RFC 8252 §7.3 loopback redirect matching."""

    _cimd_host: str = PrivateAttr(default="")
    _redirect_allowed_checker: Callable[[str], bool] | None = PrivateAttr(default=None)

    @property
    def cimd_host(self) -> str:
        """Verified hostname of the CIMD client ID URL."""
        return self._cimd_host

    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        """Validate ``redirect_uri`` with exact match, RFC 8252 §7.3 loopback port matching, and server allowlist."""
        if redirect_uri is None:
            if self.redirect_uris and len(self.redirect_uris) == 1:
                candidate = self.redirect_uris[0]
                if self._redirect_allowed_checker is not None and not self._redirect_allowed_checker(str(candidate)):
                    raise InvalidRedirectUriError("Redirect URI is not permitted by this server")
                return candidate
            raise InvalidRedirectUriError(
                "redirect_uri must be specified unless the client has exactly one registered URI"
            )

        req_str = str(redirect_uri)
        if self._redirect_allowed_checker is not None and not self._redirect_allowed_checker(req_str):
            raise InvalidRedirectUriError("Redirect URI is not permitted by this server")

        if self.redirect_uris and redirect_uri in self.redirect_uris:
            return redirect_uri

        if is_loopback_http_uri(req_str) and self.redirect_uris:
            req_parsed = urlparse(req_str)
            for registered in self.redirect_uris:
                reg_str = str(registered)
                if not is_loopback_http_uri(reg_str):
                    continue
                reg_parsed = urlparse(reg_str)
                # Literal host match: localhost, 127.0.0.1, and [::1] are not interchangeable.
                if (
                    req_parsed.hostname == reg_parsed.hostname
                    and req_parsed.path == reg_parsed.path
                    and req_parsed.query == reg_parsed.query
                ):
                    return redirect_uri

        raise InvalidRedirectUriError(f"Redirect URI '{redirect_uri}' not registered for client")


class StaticClientInformation(OAuthClientInformationFull):
    """Operator-configured static OAuth client with literal-host RFC 8252 §7.3 loopback port matching."""

    _is_static_client: bool = PrivateAttr(default=True)

    @property
    def is_static_client(self) -> bool:
        return self._is_static_client

    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        if redirect_uri is None:
            if self.redirect_uris and len(self.redirect_uris) == 1:
                return self.redirect_uris[0]
            raise InvalidRedirectUriError(
                "redirect_uri must be specified unless the client has exactly one registered URI"
            )

        if self.redirect_uris and redirect_uri in self.redirect_uris:
            return redirect_uri

        req_str = str(redirect_uri)
        if is_loopback_http_uri(req_str) and self.redirect_uris:
            req_parsed = urlparse(req_str)
            for registered in self.redirect_uris:
                reg_str = str(registered)
                if not is_loopback_http_uri(reg_str):
                    continue
                reg_parsed = urlparse(reg_str)
                if (
                    req_parsed.hostname == reg_parsed.hostname
                    and req_parsed.path == reg_parsed.path
                    and req_parsed.query == reg_parsed.query
                ):
                    return redirect_uri

        raise InvalidRedirectUriError(f"Redirect URI '{redirect_uri}' not registered for client")
