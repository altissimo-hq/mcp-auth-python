"""ASGI middleware, transport security helpers, and co-hosted ASGI routing for ``altissimo.mcp_auth``."""

from __future__ import annotations

import base64
import hmac
import json
import logging
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

import anyio
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import Message

from altissimo.mcp_auth.types import PolicyUnavailableError, PublicPaths, RefreshTokenStoreError

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from starlette.types import ASGIApp, Receive, Scope, Send

logger = logging.getLogger("altissimo.mcp_auth")

MCP_PATH = "/mcp"
HEALTH_PATH = "/health"
_MAX_REGISTER_BODY_BYTES = 16 * 1024
_MAX_TOKEN_BODY_BYTES = 1024 * 1024
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

#: Carries the current HTTP request's User-Agent for safe OAuth rejection logging.
REQUEST_USER_AGENT: ContextVar[str] = ContextVar("_mcp_auth_request_user_agent", default="")


def is_loopback_host(host: str) -> bool:
    """Return True if ``host`` is a loopback bind address (``127.0.0.1``, ``localhost``, ``::1``)."""
    return host.strip().lower().strip("[]") in _LOOPBACK_HOSTS


def build_transport_security(
    *,
    host: str,
    base_url: str,
    extra_origins: Sequence[str] = (),
) -> TransportSecuritySettings:
    """Build ``TransportSecuritySettings`` for ``base_url``, enabled client origins, and local loopback."""
    parsed = urlsplit(base_url)
    allowed_hosts = [parsed.netloc]
    if parsed.port is None:
        allowed_hosts.append(f"{parsed.netloc}:*")
    allowed_origins = [f"{parsed.scheme}://{parsed.netloc}", *extra_origins]

    if is_loopback_host(host):
        allowed_hosts += ["127.0.0.1:*", "localhost:*", "[::1]:*"]
        allowed_origins += ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(dict.fromkeys(allowed_hosts)),
        allowed_origins=list(dict.fromkeys(allowed_origins)),
    )


def build_public_paths(
    *,
    mcp_path: str = MCP_PATH,
    dcr_enabled: bool = True,
    revocation_enabled: bool = True,
) -> PublicPaths:
    """Return structured ``PublicPaths(exact=..., prefixes=...)`` for outer proxy / IAP bypass rules."""
    normalized = "/" + mcp_path.strip("/") if mcp_path.strip("/") else "/"
    exact: list[str] = [normalized, "/authorize", "/token"]
    if dcr_enabled:
        exact.append("/register")
    if revocation_enabled:
        exact.append("/revoke")

    prefixes: list[str] = []
    if normalized != "/":
        prefixes.append(f"{normalized}/")
    prefixes.extend(["/.well-known/oauth-", "/oauth/"])
    return PublicPaths(exact=tuple(exact), prefixes=tuple(prefixes))


def matches_public_paths(path: str, public_paths: PublicPaths) -> bool:
    """Return True if ``path`` matches any exact entry or prefix in ``public_paths``."""
    if path in public_paths.exact:
        return True
    return any(path.startswith(prefix) for prefix in public_paths.prefixes)


async def _run_combined_lifespan(
    mcp_app: ASGIApp,
    fallback_app: ASGIApp,
    scope: Scope,
    receive: Receive,
    send: Send,
) -> None:
    mcp_in_tx, mcp_in_rx = anyio.create_memory_object_stream[Message](4)
    mcp_out_tx, mcp_out_rx = anyio.create_memory_object_stream[Message](4)
    fb_in_tx, fb_in_rx = anyio.create_memory_object_stream[Message](4)
    fb_out_tx, fb_out_rx = anyio.create_memory_object_stream[Message](4)

    async def _drive_mcp() -> None:
        try:
            await mcp_app(scope, mcp_in_rx.receive, mcp_out_tx.send)
        except Exception as err:
            await mcp_out_tx.send({"type": "lifespan.startup.failed", "message": str(err)})
        finally:
            await mcp_out_tx.aclose()

    async def _drive_fallback() -> None:
        sent_any = False

        async def _fb_send(msg: Message) -> None:
            nonlocal sent_any
            sent_any = True
            await fb_out_tx.send(msg)

        try:
            await fallback_app(scope, fb_in_rx.receive, _fb_send)
        except Exception as err:
            if sent_any:
                await fb_out_tx.send({"type": "lifespan.shutdown.failed", "message": str(err)})
            else:
                # Apps without ASGI lifespan support (such as Django's ASGIHandler) raise on lifespan scope.
                await fb_out_tx.send({"type": "_fallback.unsupported"})
        else:
            if not sent_any:
                await fb_out_tx.send({"type": "_fallback.unsupported"})
        finally:
            await fb_out_tx.aclose()

    async with anyio.create_task_group() as tg:
        tg.start_soon(_drive_mcp)
        tg.start_soon(_drive_fallback)

        startup_event = await receive()
        await mcp_in_tx.send(startup_event)
        mcp_start = await mcp_out_rx.receive()
        if mcp_start.get("type") != "lifespan.startup.complete":
            await fb_in_tx.aclose()
            await send(mcp_start)
            return

        await fb_in_tx.send(startup_event)
        fb_start = await fb_out_rx.receive()
        fb_supported = fb_start.get("type") == "lifespan.startup.complete"
        if fb_start.get("type") == "lifespan.startup.failed":
            await mcp_in_tx.send({"type": "lifespan.shutdown"})
            await mcp_out_rx.receive()
            await send(fb_start)
            return

        await send({"type": "lifespan.startup.complete"})

        shutdown_event = await receive()
        shutdown_error: Message | None = None
        if fb_supported:
            await fb_in_tx.send(shutdown_event)
            fb_stop = await fb_out_rx.receive()
            if fb_stop.get("type") == "lifespan.shutdown.failed":
                shutdown_error = fb_stop
        else:
            await fb_in_tx.aclose()

        await mcp_in_tx.send(shutdown_event)
        mcp_stop = await mcp_out_rx.receive()
        if shutdown_error is None and mcp_stop.get("type") == "lifespan.shutdown.failed":
            shutdown_error = mcp_stop

        await send(shutdown_error or {"type": "lifespan.shutdown.complete"})


def wrap_asgi(
    fallback_app: ASGIApp,
    mcp_app: ASGIApp | None = None,
    *,
    mcp_path: str = MCP_PATH,
    dcr_enabled: bool = True,
    revocation_enabled: bool = True,
    path_matcher: Callable[[str], bool] | None = None,
) -> ASGIApp:
    """Co-host an MCP ASGI app alongside an existing ASGI app (such as Django or FastAPI).

    Runs ASGI lifespan events for both ``mcp_app`` and ``fallback_app`` (startup: MCP then
    fallback; shutdown: fallback then MCP), routes MCP/OAuth paths to ``mcp_app``, and sends
    all other requests to ``fallback_app``.

    Args:
        fallback_app: Host ASGI application receiving all non-MCP/OAuth traffic.
        mcp_app: ASGI app built by ``MCPAuth.build_http_app``, or ``None`` to return
            ``fallback_app`` directly.
        mcp_path: Streamable HTTP endpoint path routed to ``mcp_app`` (default ``"/mcp"``).
        dcr_enabled: Include ``/register`` in default public paths (default ``True``).
        revocation_enabled: Include ``/revoke`` in default public paths (default ``True``).
        path_matcher: Optional predicate overriding default public-path matching.

    Returns:
        Combined ASGI application (or ``fallback_app`` directly when ``mcp_app`` is ``None``).
    """
    if mcp_app is None:
        return fallback_app

    public_paths = build_public_paths(
        mcp_path=mcp_path,
        dcr_enabled=dcr_enabled,
        revocation_enabled=revocation_enabled,
    )
    matcher = path_matcher or (lambda p: matches_public_paths(p, public_paths))

    async def _dispatch(scope: Scope, receive: Receive, send: Send) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await _run_combined_lifespan(mcp_app, fallback_app, scope, receive, send)
            return
        if scope_type in ("http", "websocket") and matcher(str(scope.get("path", ""))):
            await mcp_app(scope, receive, send)
            return
        await fallback_app(scope, receive, send)

    return _dispatch


class HealthMiddleware:
    """Optional outer middleware answering ``GET/HEAD /health`` before ``Host`` validation."""

    def __init__(self, app: ASGIApp, payload: Mapping[str, Any]) -> None:
        self.app = app
        self.body = json.dumps(dict(payload)).encode("utf-8")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        method = str(scope.get("method", "GET")).upper()
        if scope["type"] != "http" or scope.get("path") != HEALTH_PATH or method not in ("GET", "HEAD"):
            await self.app(scope, receive, send)
            return
        body = b"" if method == "HEAD" else self.body
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        await send({"type": "http.response.body", "body": body})


def _get_header(headers: Sequence[tuple[bytes, bytes]], name: bytes) -> str:
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value.decode("latin-1")
    return ""


def _set_header(headers: Sequence[tuple[bytes, bytes]], name: bytes, value: bytes) -> list[tuple[bytes, bytes]]:
    target = name.lower()
    updated = [(k, v) for k, v in headers if k.lower() != target]
    updated.append((target, value))
    return updated


def _is_basic_auth_header(auth_header: str) -> bool:
    return len(auth_header) >= 6 and auth_header[:6].lower() == "basic "


def _decode_basic_header(auth_header: str) -> tuple[str, str] | None:
    if not _is_basic_auth_header(auth_header):
        return None
    raw = auth_header[6:].strip()
    if not raw:
        return None
    try:
        decoded = base64.b64decode(raw, validate=True).decode("utf-8")
        client_id, client_secret = decoded.split(":", 1)
    except (ValueError, UnicodeDecodeError):
        return None
    return unquote(client_id), unquote(client_secret)


def _encode_basic_header(client_id: str, client_secret: str) -> bytes:
    token = f"{quote(client_id, safe='')}:{quote(client_secret, safe='')}"
    return b"Basic " + base64.b64encode(token.encode("utf-8"))


def _extract_error_code(body: bytes) -> str:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "<non-json>"
    if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
        return parsed["error"]
    return "<unknown>"


async def _send_oauth_error(send: Send, status: int, error: str, description: str) -> None:
    payload = json.dumps({"error": error, "error_description": description}).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(payload)).encode("ascii")),
        (b"cache-control", b"no-store"),
        (b"pragma", b"no-cache"),
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": payload})


def _append_iss_to_redirect(location: str, *, issuer: str) -> str:
    parsed = urlsplit(location)
    if any(k == "iss" for k, _ in parse_qsl(parsed.query, keep_blank_values=True)):
        return location
    iss_param = urlencode({"iss": issuer})
    new_query = f"{parsed.query}&{iss_param}" if parsed.query else iss_param
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))


class ServiceUnavailableMiddleware:
    """Convert ``PolicyUnavailableError`` and ``RefreshTokenStoreError`` from auth middleware into HTTP 503."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        response_started = False

        async def _send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, receive, _send)
        except (PolicyUnavailableError, RefreshTokenStoreError):
            if response_started:
                raise
            await _send_oauth_error(
                send,
                503,
                "temporarily_unavailable",
                "Authentication backend is temporarily unavailable; please retry.",
            )


class OAuthCompatMiddleware:
    """ASGI wrapper for AS metadata flags, DCR caps, dual Basic/form client auth, RFC 9207 ``iss``, and safe logs."""

    def __init__(self, app: ASGIApp, provider: Any) -> None:
        self.app = app
        self.provider = provider

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_headers = scope.get("headers") or []
        user_agent = _get_header(raw_headers, b"user-agent") or "<unknown>"
        ua_token = REQUEST_USER_AGENT.set(user_agent)
        path = str(scope.get("path", ""))
        method = str(scope.get("method", "GET")).upper()
        response_started = False

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            if path in ("/token", "/revoke") and method == "POST":
                await self._handle_client_auth_post(scope, receive, tracking_send, user_agent, path=path)
            elif path == "/register" and method == "POST":
                await self._handle_register(scope, receive, tracking_send, user_agent)
            elif path == "/authorize" and method in ("GET", "POST"):
                await self._handle_authorize_iss(scope, receive, tracking_send)
            elif method == "GET" and path == "/.well-known/oauth-authorization-server":
                await self._handle_auth_server_metadata(scope, receive, tracking_send)
            elif method == "GET" and (
                path == "/.well-known/oauth-protected-resource"
                or path.startswith("/.well-known/oauth-protected-resource/")
            ):
                await self._handle_protected_resource_metadata(scope, receive, tracking_send)
            else:
                await self.app(scope, receive, tracking_send)
        except (PolicyUnavailableError, RefreshTokenStoreError):
            if response_started:
                raise
            await _send_oauth_error(
                send,
                503,
                "temporarily_unavailable",
                "Authentication backend is temporarily unavailable; please retry.",
            )
        finally:
            REQUEST_USER_AGENT.reset(ua_token)

    async def _handle_authorize_iss(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Ensure RFC 9207 ``iss`` is present on SDK-generated error redirects back to client callbacks."""
        issuer: str = self.provider.issuer
        internal_prefix = f"{issuer}/oauth/"

        async def iss_send(message: Any) -> None:
            if message["type"] == "http.response.start":
                status = int(message.get("status", 200))
                if 300 <= status < 400:
                    headers = list(message.get("headers") or [])
                    location = _get_header(headers, b"location")
                    if location and not location.startswith(internal_prefix) and not location.startswith("/oauth/"):
                        updated = _append_iss_to_redirect(location, issuer=issuer)
                        if updated != location:
                            headers = _set_header(headers, b"location", updated.encode("latin-1"))
                            message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, iss_send)

    async def _handle_auth_server_metadata(self, scope: Scope, receive: Receive, send: Send) -> None:
        # mcp 2.4 build_metadata omits CIMD and RFC 9207 iss flags; inject them into the 200 JSON response.
        start_message: dict[str, Any] | None = None
        chunks: list[bytes] = []

        async def buffering_send(message: Any) -> None:
            nonlocal start_message
            if message["type"] == "http.response.start":
                start_message = dict(message)
            elif message["type"] == "http.response.body":
                chunk = message.get("body") or b""
                if chunk:
                    chunks.append(chunk)
                if not message.get("more_body", False) and start_message is not None:
                    raw_body = b"".join(chunks)
                    status = int(start_message.get("status", 200))
                    headers = list(start_message.get("headers") or [])
                    if status == 200:
                        try:
                            data = json.loads(raw_body.decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            data = None
                        if isinstance(data, dict):
                            if self.provider.cimd_enabled and "client_id_metadata_document_supported" not in data:
                                data["client_id_metadata_document_supported"] = True
                            if "authorization_response_iss_parameter_supported" not in data:
                                data["authorization_response_iss_parameter_supported"] = True
                            raw_body = json.dumps(data).encode("utf-8")
                            headers = _set_header(headers, b"content-length", str(len(raw_body)).encode("ascii"))
                    await send({**start_message, "headers": headers})
                    await send({"type": "http.response.body", "body": raw_body, "more_body": False})

        await self.app(scope, receive, buffering_send)

    async def _handle_protected_resource_metadata(self, scope: Scope, receive: Receive, send: Send) -> None:
        # mcp 2.4 streamable_http_app omits resource_name when calling create_protected_resource_routes.
        start_message: dict[str, Any] | None = None
        chunks: list[bytes] = []

        async def buffering_send(message: Any) -> None:
            nonlocal start_message
            if message["type"] == "http.response.start":
                start_message = dict(message)
            elif message["type"] == "http.response.body":
                chunk = message.get("body") or b""
                if chunk:
                    chunks.append(chunk)
                if not message.get("more_body", False) and start_message is not None:
                    raw_body = b"".join(chunks)
                    status = int(start_message.get("status", 200))
                    headers = list(start_message.get("headers") or [])
                    if status == 200:
                        try:
                            data = json.loads(raw_body.decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            data = None
                        server_name = getattr(self.provider, "server_name", None)
                        if isinstance(data, dict) and server_name and "resource_name" not in data:
                            data["resource_name"] = server_name
                            raw_body = json.dumps(data).encode("utf-8")
                            headers = _set_header(headers, b"content-length", str(len(raw_body)).encode("ascii"))
                    await send({**start_message, "headers": headers})
                    await send({"type": "http.response.body", "body": raw_body, "more_body": False})

        await self.app(scope, receive, buffering_send)

    async def _handle_register(self, scope: Scope, receive: Receive, send: Send, user_agent: str) -> None:
        body_parts: list[bytes] = []
        total_bytes = 0
        more_body = True
        while more_body:
            event = await receive()
            if event["type"] == "http.disconnect":
                return
            chunk = event.get("body") or b""
            total_bytes += len(chunk)
            if total_bytes > _MAX_REGISTER_BODY_BYTES:
                logger.warning("Rejected POST /register (HTTP 413): body too large (user_agent=%r)", user_agent)
                await _send_oauth_error(
                    send,
                    413,
                    "invalid_client_metadata",
                    f"Registration request body exceeds {_MAX_REGISTER_BODY_BYTES} bytes",
                )
                return
            if chunk:
                body_parts.append(chunk)
            more_body = bool(event.get("more_body", False))

        raw_body = b"".join(body_parts)
        sent_body = False

        async def replay_receive() -> Message:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return await receive()

        status_code = 200
        error_chunks: list[bytes] = []

        async def logging_send(message: Any) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 200))
            elif message["type"] == "http.response.body" and status_code >= 400:
                chunk = message.get("body") or b""
                if chunk and sum(len(c) for c in error_chunks) < 16384:
                    error_chunks.append(chunk)
                if not message.get("more_body", False):
                    err_code = _extract_error_code(b"".join(error_chunks))
                    if err_code != "invalid_redirect_uri":
                        logger.warning(
                            "Rejected POST /register (HTTP %d): error=%s user_agent=%r",
                            status_code,
                            err_code,
                            user_agent,
                        )
            await send(message)

        await self.app(scope, replay_receive, logging_send)

    async def _handle_client_auth_post(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        user_agent: str,
        *,
        path: str,
    ) -> None:
        # Buffer request body to normalize Basic/form client credentials while keeping secrets out of logs.
        body_parts: list[bytes] = []
        total_bytes = 0
        more_body = True
        while more_body:
            event = await receive()
            if event["type"] == "http.disconnect":
                return
            chunk = event.get("body") or b""
            total_bytes += len(chunk)
            if total_bytes > _MAX_TOKEN_BODY_BYTES:
                logger.warning("Rejected POST %s (HTTP 413): body too large (user_agent=%r)", path, user_agent)
                await _send_oauth_error(send, 413, "invalid_request", "Request body too large")
                return
            if chunk:
                body_parts.append(chunk)
            more_body = bool(event.get("more_body", False))

        raw_body = b"".join(body_parts)
        raw_headers = list(scope.get("headers") or [])
        auth_header = _get_header(raw_headers, b"authorization")
        content_type = _get_header(raw_headers, b"content-type").split(";", 1)[0].strip().lower()

        basic_id: str | None = None
        basic_secret: str | None = None
        basic_malformed = False
        if _is_basic_auth_header(auth_header):
            decoded = _decode_basic_header(auth_header)
            if decoded is None:
                basic_malformed = True
            else:
                basic_id, basic_secret = decoded

        form_pairs: list[tuple[str, str]] = []
        body_client_id: str | None = None
        body_client_secret: str | None = None
        if content_type == "application/x-www-form-urlencoded":
            try:
                form_pairs = parse_qsl(raw_body.decode("utf-8"), keep_blank_values=True)
            except UnicodeDecodeError:
                form_pairs = []
            for key, value in form_pairs:
                if key == "client_id" and body_client_id is None:
                    body_client_id = value
                elif key == "client_secret" and body_client_secret is None:
                    body_client_secret = value

        has_basic_secret = bool(basic_secret)
        has_body_secret = bool(body_client_secret)
        if basic_malformed:
            secret_arrival = "header_malformed"
        elif has_basic_secret and has_body_secret:
            secret_arrival = "both"
        elif has_basic_secret:
            secret_arrival = "header"
        elif has_body_secret:
            secret_arrival = "body"
        else:
            secret_arrival = "missing"

        lookup_client_id = body_client_id or basic_id
        client = await self.provider.get_client(lookup_client_id) if lookup_client_id else None
        registered_method = client.token_endpoint_auth_method if client is not None else "<unknown>"

        if basic_id and body_client_id and basic_id != body_client_id:
            logger.warning(
                "Rejected POST %s (HTTP 401): error=invalid_client registered_auth_method=%s "
                "secret_arrival=%s reason=client_id_mismatch user_agent=%r",
                path,
                registered_method,
                secret_arrival,
                user_agent,
            )
            await _send_oauth_error(
                send,
                401,
                "invalid_client",
                "Client ID mismatch between Authorization header and request body",
            )
            return

        if (
            has_basic_secret
            and has_body_secret
            and basic_secret is not None
            and body_client_secret is not None
            and not hmac.compare_digest(basic_secret.encode("utf-8"), body_client_secret.encode("utf-8"))
        ):
            logger.warning(
                "Rejected POST %s (HTTP 401): error=invalid_client registered_auth_method=%s "
                "secret_arrival=both_mismatch user_agent=%r",
                path,
                registered_method,
                user_agent,
            )
            await _send_oauth_error(
                send,
                401,
                "invalid_client",
                "Conflicting client_secret in Authorization header and request body",
            )
            return

        forwarded_headers = raw_headers
        forwarded_body = raw_body
        headers_changed = False

        if _is_basic_auth_header(auth_header) and not auth_header.startswith("Basic "):
            forwarded_headers = _set_header(
                forwarded_headers,
                b"authorization",
                b"Basic " + auth_header[6:].encode("latin-1"),
            )
            headers_changed = True

        if (
            client is not None
            and client.token_endpoint_auth_method == "client_secret_basic"
            and has_body_secret
            and not has_basic_secret
            and not basic_malformed
            and body_client_id
            and body_client_secret is not None
        ):
            forwarded_headers = _set_header(
                forwarded_headers,
                b"authorization",
                _encode_basic_header(body_client_id, body_client_secret),
            )
            headers_changed = True

        if (
            content_type == "application/x-www-form-urlencoded"
            and client is not None
            and client.token_endpoint_auth_method == "client_secret_post"
            and has_basic_secret
            and not has_body_secret
            and not basic_malformed
            and basic_id
            and basic_secret is not None
        ):
            updated_pairs = [(k, v) for k, v in form_pairs if k != "client_secret"]
            updated_pairs.append(("client_secret", basic_secret))
            forwarded_body = urlencode(updated_pairs).encode("utf-8")
            forwarded_headers = _set_header(
                forwarded_headers,
                b"content-length",
                str(len(forwarded_body)).encode("ascii"),
            )
            headers_changed = True

        forwarded_scope: Scope = {**scope, "headers": forwarded_headers} if headers_changed else scope

        sent_body = False

        async def replay_receive() -> Message:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": forwarded_body, "more_body": False}
            return await receive()

        status_code = 200
        error_chunks: list[bytes] = []

        async def logging_send(message: Any) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 200))
            elif message["type"] == "http.response.body" and status_code >= 400:
                chunk = message.get("body") or b""
                if chunk and sum(len(c) for c in error_chunks) < 16384:
                    error_chunks.append(chunk)
                if not message.get("more_body", False):
                    err_code = _extract_error_code(b"".join(error_chunks))
                    logger.warning(
                        "Rejected POST %s (HTTP %d): error=%s registered_auth_method=%s "
                        "secret_arrival=%s user_agent=%r",
                        path,
                        status_code,
                        err_code,
                        registered_method,
                        secret_arrival,
                        user_agent,
                    )
            await send(message)

        await self.app(forwarded_scope, replay_receive, logging_send)
