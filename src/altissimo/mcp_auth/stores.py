"""Async ``RefreshTokenStore`` protocol and built-in in-memory, Firestore REST, and stateless stores."""

from __future__ import annotations

import hmac
import inspect
import logging
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import anyio
import httpx

from altissimo.mcp_auth.types import FamilyAlreadyExistsError, RefreshRotateResult, RefreshTokenStoreError

logger = logging.getLogger("altissimo.mcp_auth")

DEFAULT_FIRESTORE_DATABASE = "(default)"
DEFAULT_FIRESTORE_COLLECTION = "mcp_auth_refresh_families"
REFRESH_REUSE_GRACE_SECONDS = 60
MIN_REFRESH_GRACE_SECONDS = 0
MAX_REFRESH_GRACE_SECONDS = 300


def _validate_reuse_grace_seconds(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("reuse_grace_seconds must be an integer")
    if value < MIN_REFRESH_GRACE_SECONDS or value > MAX_REFRESH_GRACE_SECONDS:
        raise ValueError(
            f"reuse_grace_seconds must be between {MIN_REFRESH_GRACE_SECONDS} and {MAX_REFRESH_GRACE_SECONDS}"
        )
    return value


_REFRESH_STORE_MAX_ENTRIES = 4096
_FIRESTORE_API_BASE = "https://firestore.googleapis.com/v1"
_FIRESTORE_SCOPE = "https://www.googleapis.com/auth/datastore"
_FIRESTORE_TIMEOUT_SECONDS = 5.0
_FIRESTORE_MAX_TX_RETRIES = 5
_FIRESTORE_PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9-:.]{1,127}$")
_FIRESTORE_DATABASE_RE = re.compile(r"^(\(default\)|[a-z][a-z0-9-]{2,62}[a-z0-9])$")
_FIRESTORE_COLLECTION_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_FAMILY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")

AccessTokenProvider = Callable[[], str | Awaitable[str]]


def validate_firestore_project(raw: str, *, name: str = "firestore_project") -> str:
    project = raw.strip()
    if not project or ".." in project or "/" in project or not _FIRESTORE_PROJECT_RE.match(project):
        raise ValueError(f"Invalid {name}: {raw!r}")
    return project


def validate_firestore_database(raw: str, *, name: str = "firestore_database") -> str:
    database = raw.strip()
    if not database or not _FIRESTORE_DATABASE_RE.match(database):
        raise ValueError(f"Invalid {name}: {raw!r}")
    return database


def validate_firestore_collection(raw: str, *, name: str = "firestore_collection") -> str:
    collection = raw.strip()
    if not collection or not _FIRESTORE_COLLECTION_RE.match(collection):
        raise ValueError(f"Invalid {name}: {raw!r}")
    return collection


def _format_rfc3339(epoch_seconds: int) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _import_google_adc() -> tuple[Any, Any]:
    try:
        import google.auth
        from google.auth.transport import requests as google_requests
    except ImportError as err:
        raise ImportError(
            "FirestoreRefreshTokenStore with Google ADC requires the google extra. "
            'Install with: pip install "altissimo-mcp-auth[google]"'
        ) from err
    return google.auth, google_requests


class RefreshTokenStore(Protocol):
    """Async persistence contract for rotating public-client refresh token families."""

    async def create_family(
        self,
        *,
        family_id: str,
        client_id: str,
        jti: str,
        expires_at: int,
    ) -> None:
        """Persist a new non-revoked refresh token family, failing if ``family_id`` already exists."""
        ...

    async def rotate_family(
        self,
        *,
        family_id: str,
        client_id: str,
        presented_jti: str,
        new_jti: str,
        expires_at: int,
    ) -> RefreshRotateResult:
        """Atomically advance ``current_jti`` or revoke the family on token reuse."""
        ...

    async def revoke_family(self, *, family_id: str) -> None:
        """Idempotently mark a refresh token family as revoked if it exists."""
        ...


@dataclass
class _RefreshFamilyRecord:
    client_id: str
    current_jti: str
    expires_at: int
    previous_jti: str | None = None
    rotated_at: float | None = None
    revoked: bool = False


class InMemoryRefreshTokenStore:
    """Thread-safe bounded LRU in-memory ``RefreshTokenStore`` with atomic rotation and grace window.

    Args:
        max_entries: Maximum concurrent refresh families kept in memory before LRU eviction (default 4096).
        clock: Optional epoch clock ``() -> float`` for deterministic tests.
        reuse_grace_seconds: Grace window in seconds for concurrent refresh retries (0-300, default 60).

    Raises:
        ValueError: if ``reuse_grace_seconds`` is outside ``0..300``.
    """

    def __init__(
        self,
        *,
        max_entries: int = _REFRESH_STORE_MAX_ENTRIES,
        clock: Callable[[], float] | None = None,
        reuse_grace_seconds: int = REFRESH_REUSE_GRACE_SECONDS,
    ) -> None:
        self._max_entries = max(1, max_entries)
        self._clock = clock or time.time
        self._reuse_grace_seconds = _validate_reuse_grace_seconds(reuse_grace_seconds)
        self._lock = threading.Lock()
        self._families: OrderedDict[str, _RefreshFamilyRecord] = OrderedDict()

    @property
    def reuse_grace_seconds(self) -> int:
        """Configured grace window (seconds) for concurrent refresh retries."""
        return self._reuse_grace_seconds

    def _prune_locked(self, now: float) -> None:
        expired = [fid for fid, rec in self._families.items() if rec.expires_at <= now]
        for fid in expired:
            self._families.pop(fid, None)

    async def create_family(
        self,
        *,
        family_id: str,
        client_id: str,
        jti: str,
        expires_at: int,
    ) -> None:
        if not _FAMILY_ID_RE.match(family_id):
            raise ValueError("Invalid refresh token family ID")
        with self._lock:
            self._prune_locked(self._clock())
            if family_id in self._families:
                raise FamilyAlreadyExistsError("Refresh token family already exists")
            while len(self._families) >= self._max_entries:
                self._families.popitem(last=False)
            self._families[family_id] = _RefreshFamilyRecord(
                client_id=client_id,
                current_jti=jti,
                expires_at=expires_at,
                revoked=False,
            )

    async def rotate_family(
        self,
        *,
        family_id: str,
        client_id: str,
        presented_jti: str,
        new_jti: str,
        expires_at: int,
    ) -> RefreshRotateResult:
        if not _FAMILY_ID_RE.match(family_id):
            return RefreshRotateResult("unknown")
        with self._lock:
            now = self._clock()
            record = self._families.get(family_id)
            if record is None:
                return RefreshRotateResult("unknown")
            if now >= record.expires_at:
                self._families.pop(family_id, None)
                return RefreshRotateResult("unknown")
            if record.revoked:
                return RefreshRotateResult("reused")
            if record.client_id != client_id:
                record.revoked = True
                self._families.move_to_end(family_id)
                return RefreshRotateResult("reused")
            if hmac.compare_digest(record.current_jti, presented_jti):
                record.previous_jti = record.current_jti
                record.current_jti = new_jti
                record.rotated_at = now
                record.expires_at = expires_at
                self._families.move_to_end(family_id)
                return RefreshRotateResult("ok", active_jti=new_jti)
            if (
                record.previous_jti is not None
                and record.rotated_at is not None
                and hmac.compare_digest(record.previous_jti, presented_jti)
                and now <= record.rotated_at + self._reuse_grace_seconds
            ):
                self._families.move_to_end(family_id)
                return RefreshRotateResult("ok", active_jti=record.current_jti)
            record.revoked = True
            self._families.move_to_end(family_id)
            return RefreshRotateResult("reused")

    async def revoke_family(self, *, family_id: str) -> None:
        if not _FAMILY_ID_RE.match(family_id):
            return
        with self._lock:
            record = self._families.get(family_id)
            if record is not None:
                record.revoked = True
                self._families.move_to_end(family_id)


class FirestoreRefreshTokenStore:
    """Standalone Cloud Firestore REST API ``RefreshTokenStore`` using atomic read-write transactions.

    Uses lazy ``google-auth`` ADC when ``token_provider`` is omitted so core installs stay
    independent of ``google-auth`` and host apps never share a Firestore client with auth state.

    Args:
        project_id: Google Cloud project ID hosting the Firestore database.
        collection: Firestore collection name for refresh families (default ``"mcp_auth_refresh_families"``).
        database: Firestore database ID (default ``"(default)"``).
        token_provider: Optional sync/async callable returning a Bearer access token (bypasses ADC).
        transport: Optional injectable ``httpx.AsyncBaseTransport`` for tests.
        clock: Optional epoch clock ``() -> float`` for deterministic tests.
        max_tx_retries: Maximum retry attempts on contention or transient 429/503/network errors (default 5).
        reuse_grace_seconds: Grace window in seconds for concurrent refresh retries (0-300, default 60).

    Raises:
        ImportError: if ``token_provider`` is omitted and ``google-auth`` is not installed.
        ValueError: if project/database/collection identifiers or ``reuse_grace_seconds`` are invalid.
    """

    def __init__(
        self,
        *,
        project_id: str,
        collection: str = DEFAULT_FIRESTORE_COLLECTION,
        database: str = DEFAULT_FIRESTORE_DATABASE,
        token_provider: AccessTokenProvider | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        max_tx_retries: int = _FIRESTORE_MAX_TX_RETRIES,
        reuse_grace_seconds: int = REFRESH_REUSE_GRACE_SECONDS,
    ) -> None:
        self.project_id = validate_firestore_project(project_id)
        self.database = validate_firestore_database(database)
        self.collection = validate_firestore_collection(collection)
        if token_provider is None:
            _import_google_adc()
        self._token_provider = token_provider
        self._transport = transport
        self._clock = clock or time.time
        self._max_tx_retries = max(1, max_tx_retries)
        self._reuse_grace_seconds = _validate_reuse_grace_seconds(reuse_grace_seconds)
        self._documents_base = f"{_FIRESTORE_API_BASE}/projects/{self.project_id}/databases/{self.database}/documents"
        self._adc_lock = threading.Lock()
        self._adc_credentials: Any | None = None

    @property
    def reuse_grace_seconds(self) -> int:
        """Configured grace window (seconds) for concurrent refresh retries."""
        return self._reuse_grace_seconds

    def _document_name(self, family_id: str) -> str:
        return f"projects/{self.project_id}/databases/{self.database}/documents/{self.collection}/{family_id}"

    def _document_url(self, family_id: str) -> str:
        return f"{self._documents_base}/{self.collection}/{family_id}"

    @staticmethod
    def _encode_fields(
        *,
        client_id: str,
        current_jti: str,
        revoked: bool,
        expires_at: int,
        previous_jti: str | None = None,
        rotated_at: int | None = None,
    ) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "client_id": {"stringValue": client_id},
            "current_jti": {"stringValue": current_jti},
            "revoked": {"booleanValue": revoked},
            "expires_at": {"integerValue": str(expires_at)},
            "expireAt": {"timestampValue": _format_rfc3339(expires_at)},
        }
        if previous_jti is not None:
            fields["previous_jti"] = {"stringValue": previous_jti}
        if rotated_at is not None:
            fields["rotated_at"] = {"integerValue": str(rotated_at)}
        return fields

    @staticmethod
    def _decode_fields(fields: Any) -> _RefreshFamilyRecord:
        if not isinstance(fields, dict):
            raise RefreshTokenStoreError("Invalid Firestore document payload")
        client_id = fields.get("client_id", {}).get("stringValue")
        current_jti = fields.get("current_jti", {}).get("stringValue")
        revoked = fields.get("revoked", {}).get("booleanValue", False)
        raw_expires = fields.get("expires_at", {}).get("integerValue")
        if (
            not isinstance(client_id, str)
            or not client_id
            or not isinstance(current_jti, str)
            or not current_jti
            or not isinstance(revoked, bool)
            or raw_expires is None
        ):
            raise RefreshTokenStoreError("Incomplete Firestore refresh family document")
        try:
            expires_at = int(raw_expires)
        except (TypeError, ValueError) as err:
            raise RefreshTokenStoreError("Invalid expires_at in Firestore refresh family document") from err

        raw_prev = fields.get("previous_jti", {}).get("stringValue")
        previous_jti = raw_prev if isinstance(raw_prev, str) and raw_prev else None
        raw_rotated = fields.get("rotated_at", {}).get("integerValue")
        rotated_at: float | None = None
        if raw_rotated is not None:
            try:
                rotated_at = float(int(raw_rotated))
            except (TypeError, ValueError) as err:
                raise RefreshTokenStoreError("Invalid rotated_at in Firestore refresh family document") from err

        return _RefreshFamilyRecord(
            client_id=client_id,
            current_jti=current_jti,
            expires_at=expires_at,
            previous_jti=previous_jti,
            rotated_at=rotated_at,
            revoked=revoked,
        )

    def _get_adc_token_sync(self) -> str:
        google_auth, google_requests = _import_google_adc()
        with self._adc_lock:
            if self._adc_credentials is None:
                creds, _ = google_auth.default(scopes=[_FIRESTORE_SCOPE])
                self._adc_credentials = creds
            if not self._adc_credentials.valid or not self._adc_credentials.token:
                self._adc_credentials.refresh(google_requests.Request())
            token = self._adc_credentials.token
            if not isinstance(token, str) or not token:
                raise RefreshTokenStoreError("Failed to obtain Google Cloud ADC access token for Firestore")
            return token

    async def _get_access_token(self) -> str:
        try:
            if self._token_provider is not None:
                result = self._token_provider()
                token = await result if inspect.isawaitable(result) else result
                if not isinstance(token, str) or not token:
                    raise RefreshTokenStoreError("Firestore token provider returned an empty token")
                return token
            return await anyio.to_thread.run_sync(self._get_adc_token_sync)
        except RefreshTokenStoreError:
            raise
        except Exception as err:  # never leak Google ADC internals or tokens
            logger.warning("Failed to obtain Firestore access token")
            raise RefreshTokenStoreError("Failed to obtain Firestore access token") from err

    def _http_client(self) -> httpx.AsyncClient:
        # Disable redirects and proxy/netrc env vars so Google ADC bearer tokens cannot be redirected.
        return httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(_FIRESTORE_TIMEOUT_SECONDS),
        )

    async def _rollback(self, http: httpx.AsyncClient, headers: dict[str, str], transaction: str) -> None:
        try:
            await http.post(
                f"{self._documents_base}:rollback",
                headers=headers,
                json={"transaction": transaction},
            )
        except httpx.HTTPError:
            return

    async def create_family(
        self,
        *,
        family_id: str,
        client_id: str,
        jti: str,
        expires_at: int,
    ) -> None:
        if not _FAMILY_ID_RE.match(family_id):
            raise ValueError("Invalid refresh token family ID")
        access_token = await self._get_access_token()
        headers = {"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"}
        body = {
            "writes": [
                {
                    "update": {
                        "name": self._document_name(family_id),
                        "fields": self._encode_fields(
                            client_id=client_id,
                            current_jti=jti,
                            revoked=False,
                            expires_at=expires_at,
                        ),
                    },
                    "currentDocument": {"exists": False},
                }
            ]
        }
        try:
            async with self._http_client() as http:
                resp = await http.post(f"{self._documents_base}:commit", headers=headers, json=body)
        except httpx.HTTPError as err:
            logger.warning("Firestore create_family failed: network error")
            raise RefreshTokenStoreError("Failed to persist refresh token family") from err
        if resp.status_code == 409:
            raise FamilyAlreadyExistsError("Refresh token family already exists")
        if resp.status_code != 200:
            logger.warning("Firestore create_family failed with HTTP %d", resp.status_code)
            raise RefreshTokenStoreError("Failed to persist refresh token family")

    async def rotate_family(
        self,
        *,
        family_id: str,
        client_id: str,
        presented_jti: str,
        new_jti: str,
        expires_at: int,
    ) -> RefreshRotateResult:
        if not _FAMILY_ID_RE.match(family_id):
            return RefreshRotateResult("unknown")
        access_token = await self._get_access_token()
        headers = {"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"}
        doc_name = self._document_name(family_id)
        doc_url = self._document_url(family_id)

        try:
            async with self._http_client() as http:
                for attempt in range(self._max_tx_retries):
                    tx: str | None = None
                    tx_open = False
                    try:
                        begin_resp = await http.post(
                            f"{self._documents_base}:beginTransaction",
                            headers=headers,
                            json={"options": {"readWrite": {}}},
                        )
                        if begin_resp.status_code in (429, 503):
                            if attempt + 1 < self._max_tx_retries:
                                await anyio.sleep(0.02 * (attempt + 1))
                                continue
                            logger.warning("Firestore beginTransaction failed with HTTP %d", begin_resp.status_code)
                            raise RefreshTokenStoreError("Failed to start Firestore transaction")
                        if begin_resp.status_code != 200:
                            logger.warning("Firestore beginTransaction failed with HTTP %d", begin_resp.status_code)
                            raise RefreshTokenStoreError("Failed to start Firestore transaction")
                        try:
                            tx = begin_resp.json().get("transaction")
                        except ValueError as err:
                            raise RefreshTokenStoreError("Invalid Firestore beginTransaction response") from err
                        if not isinstance(tx, str) or not tx:
                            raise RefreshTokenStoreError("Missing transaction ID from Firestore")
                        tx_open = True

                        get_resp = await http.get(doc_url, headers=headers, params={"transaction": tx})
                        if get_resp.status_code == 404:
                            return RefreshRotateResult("unknown")
                        if get_resp.status_code in (429, 503) and attempt + 1 < self._max_tx_retries:
                            await anyio.sleep(0.02 * (attempt + 1))
                            continue
                        if get_resp.status_code != 200:
                            logger.warning("Firestore document read failed with HTTP %d", get_resp.status_code)
                            raise RefreshTokenStoreError("Failed to read refresh token family")

                        try:
                            record = self._decode_fields(get_resp.json().get("fields"))
                        except (ValueError, RefreshTokenStoreError) as err:
                            raise RefreshTokenStoreError("Invalid refresh token family record") from err

                        now = self._clock()
                        if now >= record.expires_at:
                            return RefreshRotateResult("unknown")
                        if record.revoked:
                            return RefreshRotateResult("reused")

                        if record.client_id == client_id and hmac.compare_digest(record.current_jti, presented_jti):
                            result = RefreshRotateResult("ok", active_jti=new_jti)
                            updated_fields = self._encode_fields(
                                client_id=client_id,
                                current_jti=new_jti,
                                revoked=False,
                                expires_at=expires_at,
                                previous_jti=record.current_jti,
                                rotated_at=int(now),
                            )
                        elif (
                            record.client_id == client_id
                            and record.previous_jti is not None
                            and record.rotated_at is not None
                            and hmac.compare_digest(record.previous_jti, presented_jti)
                            and now <= record.rotated_at + self._reuse_grace_seconds
                        ):
                            return RefreshRotateResult("ok", active_jti=record.current_jti)
                        else:
                            result = RefreshRotateResult("reused")
                            updated_fields = self._encode_fields(
                                client_id=record.client_id,
                                current_jti=record.current_jti,
                                revoked=True,
                                expires_at=record.expires_at,
                                previous_jti=record.previous_jti,
                                rotated_at=int(record.rotated_at) if record.rotated_at is not None else None,
                            )

                        commit_resp = await http.post(
                            f"{self._documents_base}:commit",
                            headers=headers,
                            json={
                                "transaction": tx,
                                "writes": [
                                    {
                                        "update": {"name": doc_name, "fields": updated_fields},
                                        "currentDocument": {"exists": True},
                                    }
                                ],
                            },
                        )
                        if commit_resp.status_code == 200:
                            tx_open = False
                            return result
                        if commit_resp.status_code == 409:
                            tx_open = False
                            if attempt + 1 < self._max_tx_retries:
                                await anyio.sleep(0.02 * (attempt + 1))
                                continue
                            raise RefreshTokenStoreError("Refresh token rotation aborted due to transaction contention")
                        if commit_resp.status_code in (429, 503):
                            if attempt + 1 < self._max_tx_retries:
                                await anyio.sleep(0.02 * (attempt + 1))
                                continue
                            logger.warning("Firestore commit failed with HTTP %d", commit_resp.status_code)
                            raise RefreshTokenStoreError("Failed to commit refresh token rotation")
                        logger.warning("Firestore commit failed with HTTP %d", commit_resp.status_code)
                        raise RefreshTokenStoreError("Failed to commit refresh token rotation")
                    except httpx.HTTPError as err:
                        if attempt + 1 < self._max_tx_retries:
                            await anyio.sleep(0.02 * (attempt + 1))
                            continue
                        logger.warning("Firestore rotate_family failed: network error")
                        raise RefreshTokenStoreError("Failed to rotate refresh token family") from err
                    finally:
                        if tx_open and tx is not None:
                            await self._rollback(http, headers, tx)
        except RefreshTokenStoreError:
            raise
        except httpx.HTTPError as err:
            logger.warning("Firestore rotate_family failed: network error")
            raise RefreshTokenStoreError("Failed to rotate refresh token family") from err

        raise RefreshTokenStoreError("Refresh token rotation aborted after retries")

    async def revoke_family(self, *, family_id: str) -> None:
        if not _FAMILY_ID_RE.match(family_id):
            return
        access_token = await self._get_access_token()
        headers = {"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"}
        try:
            async with self._http_client() as http:
                resp = await http.patch(
                    self._document_url(family_id),
                    headers=headers,
                    params={"updateMask.fieldPaths": "revoked", "currentDocument.exists": "true"},
                    json={"fields": {"revoked": {"booleanValue": True}}},
                )
        except httpx.HTTPError as err:
            logger.warning("Firestore revoke_family failed: network error")
            raise RefreshTokenStoreError("Failed to revoke refresh token family") from err
        if resp.status_code not in (200, 404):
            logger.warning("Firestore revoke_family failed with HTTP %d", resp.status_code)
            raise RefreshTokenStoreError("Failed to revoke refresh token family")


class StatelessRefreshTokenStore:
    """Stateless refresh token mode without server-side family storage or reuse detection.

    OAuth 2.1 §4.3.1 requires public-client refresh tokens to be sender-constrained or rotated
    with reuse detection. Pass ``allow_stateless_public_refresh=True`` only if you explicitly
    accept the stateless public-client tradeoff (no reuse detection and no ``/revoke`` endpoint).
    """

    def __init__(self, *, allow_stateless_public_refresh: bool = False) -> None:
        self.allow_stateless_public_refresh = allow_stateless_public_refresh

    async def create_family(
        self,
        *,
        family_id: str,
        client_id: str,
        jti: str,
        expires_at: int,
    ) -> None:
        return None

    async def rotate_family(
        self,
        *,
        family_id: str,
        client_id: str,
        presented_jti: str,
        new_jti: str,
        expires_at: int,
    ) -> RefreshRotateResult:
        if not self.allow_stateless_public_refresh:
            return RefreshRotateResult("unknown")
        return RefreshRotateResult("ok", active_jti=new_jti)

    async def revoke_family(self, *, family_id: str) -> None:
        return None
