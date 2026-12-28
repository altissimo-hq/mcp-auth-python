"""Tests for RefreshTokenStore contract (InMemory & mocked Firestore REST) and error handling."""

from __future__ import annotations

import json
import logging
import threading
from typing import Any

import httpx
import pytest

from altissimo.mcp_auth import (
    FirestoreRefreshTokenStore,
    InMemoryRefreshTokenStore,
    RefreshTokenStoreError,
    StatelessRefreshTokenStore,
)
from altissimo.mcp_auth.testing import assert_refresh_store_contract


class _FakeFirestoreREST:
    """In-memory Firestore REST API simulator supporting atomic read-write transactions and 409 contention."""

    def __init__(self, *, inject_409_once: bool = False) -> None:
        self._lock = threading.Lock()
        self._docs: dict[str, dict[str, Any]] = {}
        self._versions: dict[str, int] = {}
        self._tx_snapshots: dict[str, dict[str, int]] = {}
        self._tx_counter = 0
        self._inject_409_once = inject_409_once
        self.commit_attempts = 0
        self.last_token: str | None = None

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.last_token = request.headers.get("authorization")
        url = str(request.url)
        path = request.url.path

        if path.endswith(":beginTransaction") and request.method == "POST":
            with self._lock:
                self._tx_counter += 1
                tx_id = f"tx-{self._tx_counter}"
                self._tx_snapshots[tx_id] = {}
            return httpx.Response(200, json={"transaction": tx_id})

        if path.endswith(":rollback") and request.method == "POST":
            body = json.loads(request.content.decode("utf-8"))
            with self._lock:
                self._tx_snapshots.pop(body.get("transaction"), None)
            return httpx.Response(200, json={})

        if path.endswith(":commit") and request.method == "POST":
            body = json.loads(request.content.decode("utf-8"))
            tx = body.get("transaction")
            writes = body.get("writes") or []
            with self._lock:
                self.commit_attempts += 1
                if self._inject_409_once and tx is not None:
                    self._inject_409_once = False
                    self._tx_snapshots.pop(tx, None)
                    return httpx.Response(409, json={"error": {"code": 409, "status": "ABORTED"}})
                snapshot = self._tx_snapshots.pop(tx, None) if tx is not None else None
                for write in writes:
                    update = write["update"]
                    name = update["name"]
                    precond = write.get("currentDocument") or {}
                    exists = name in self._docs
                    if precond.get("exists") is False and exists:
                        return httpx.Response(409, json={"error": {"code": 409, "status": "ALREADY_EXISTS"}})
                    if precond.get("exists") is True and not exists:
                        return httpx.Response(404, json={"error": {"code": 404, "status": "NOT_FOUND"}})
                    if snapshot is not None and name in snapshot and self._versions.get(name, 0) != snapshot[name]:
                        return httpx.Response(409, json={"error": {"code": 409, "status": "ABORTED"}})
                    self._docs[name] = update["fields"]
                    self._versions[name] = self._versions.get(name, 0) + 1
            return httpx.Response(200, json={"writeResults": [{}]})

        if request.method == "GET" and "/documents/" in path:
            doc_name = path.split("/v1/", 1)[1]
            tx = request.url.params.get("transaction")
            with self._lock:
                if doc_name not in self._docs:
                    return httpx.Response(404, json={"error": {"code": 404, "status": "NOT_FOUND"}})
                if tx is not None and tx in self._tx_snapshots:
                    self._tx_snapshots[tx][doc_name] = self._versions.get(doc_name, 0)
                fields = json.loads(json.dumps(self._docs[doc_name]))
            return httpx.Response(200, json={"name": doc_name, "fields": fields})

        if request.method == "PATCH" and "/documents/" in path:
            doc_name = path.split("/v1/", 1)[1]
            body = json.loads(request.content.decode("utf-8"))
            with self._lock:
                if doc_name not in self._docs:
                    return httpx.Response(404, json={"error": {"code": 404, "status": "NOT_FOUND"}})
                self._docs[doc_name].update(body.get("fields") or {})
                self._versions[doc_name] = self._versions.get(doc_name, 0) + 1
            return httpx.Response(200, json={"name": doc_name, "fields": self._docs[doc_name]})

        return httpx.Response(400, json={"error": f"Unhandled {request.method} {url}"})


async def test_in_memory_store_passes_contract():
    await assert_refresh_store_contract(
        lambda clock, grace: InMemoryRefreshTokenStore(clock=clock, reuse_grace_seconds=grace)
    )


async def test_firestore_store_passes_contract():
    def factory(clock: Any, grace: int) -> FirestoreRefreshTokenStore:
        sim = _FakeFirestoreREST()
        return FirestoreRefreshTokenStore(
            project_id="test-project",
            collection="mcp_auth_refresh_families",
            token_provider=lambda: "secret-adc-bearer-token-do-not-log",
            transport=httpx.MockTransport(sim.handler),
            clock=clock,
            reuse_grace_seconds=grace,
        )

    await assert_refresh_store_contract(factory)


async def test_firestore_contention_retry_and_error_log_hygiene(caplog):
    sim = _FakeFirestoreREST(inject_409_once=True)
    secret_adc = "ya29.super-secret-adc-token-xyz"
    store = FirestoreRefreshTokenStore(
        project_id="test-project",
        collection="mcp_auth_refresh_families",
        token_provider=lambda: secret_adc,
        transport=httpx.MockTransport(sim.handler),
        max_tx_retries=3,
    )
    await store.create_family(family_id="family_retry_0001", client_id="c1", jti="j1", expires_at=9_999_999_999)
    res = await store.rotate_family(
        family_id="family_retry_0001",
        client_id="c1",
        presented_jti="j1",
        new_jti="j2",
        expires_at=9_999_999_999,
    )
    assert res.outcome == "ok"
    assert res.active_jti == "j2"
    assert sim.commit_attempts >= 3  # 1 create + 1 aborted 409 + 1 succeeded retry

    # Network/500 failure raises RefreshTokenStoreError and never leaks ADC token in logs.
    broken = FirestoreRefreshTokenStore(
        project_id="test-project",
        collection="mcp_auth_refresh_families",
        token_provider=lambda: secret_adc,
        transport=httpx.MockTransport(lambda _r: httpx.Response(500, text="internal error")),
    )
    with caplog.at_level(logging.DEBUG, logger="altissimo.mcp_auth"), pytest.raises(RefreshTokenStoreError):
        await broken.create_family(family_id="family_fail_0002", client_id="c1", jti="j1", expires_at=9_999_999_999)
    assert secret_adc not in caplog.text


async def test_in_memory_store_lru_eviction_and_stateless_store():
    store = InMemoryRefreshTokenStore(max_entries=2)
    await store.create_family(family_id="family_lru_0001", client_id="c", jti="1", expires_at=9_999_999_999)
    await store.create_family(family_id="family_lru_0002", client_id="c", jti="2", expires_at=9_999_999_999)
    await store.create_family(family_id="family_lru_0003", client_id="c", jti="3", expires_at=9_999_999_999)
    # Oldest entry evicted.
    evicted = await store.rotate_family(
        family_id="family_lru_0001", client_id="c", presented_jti="1", new_jti="1b", expires_at=9_999_999_999
    )
    assert evicted.outcome == "unknown"

    stateless_strict = StatelessRefreshTokenStore(allow_stateless_public_refresh=False)
    r_denied = await stateless_strict.rotate_family(
        family_id="family_st_0001", client_id="c", presented_jti="1", new_jti="2", expires_at=9_999_999_999
    )
    assert r_denied.outcome == "unknown"

    stateless_opt_in = StatelessRefreshTokenStore(allow_stateless_public_refresh=True)
    r_ok = await stateless_opt_in.rotate_family(
        family_id="family_st_0001", client_id="c", presented_jti="1", new_jti="2", expires_at=9_999_999_999
    )
    assert r_ok.outcome == "ok"
    assert r_ok.active_jti == "2"


def test_store_reuse_grace_seconds_is_bounded_and_matches_mcp_auth():
    """#15: built-in stores enforce 0-300s grace bounds and MCPAuth rejects mismatched grace."""
    from altissimo.mcp_auth import AllowAll, MCPAuth
    from altissimo.mcp_auth.testing import FakeIdentityProvider

    for bad in (-1, 301, True):
        with pytest.raises(ValueError, match="reuse_grace_seconds"):
            InMemoryRefreshTokenStore(reuse_grace_seconds=bad)
        with pytest.raises(ValueError, match="reuse_grace_seconds"):
            FirestoreRefreshTokenStore(project_id="proj", token_provider=lambda: "tok", reuse_grace_seconds=bad)

    store = InMemoryRefreshTokenStore(reuse_grace_seconds=30)
    assert store.reuse_grace_seconds == 30
    with pytest.raises(ValueError, match="refresh_grace_seconds"):
        MCPAuth(
            base_url="https://mcp.example.com",
            signing_keys="k" * 40,
            identity_provider=FakeIdentityProvider(),
            policy=AllowAll(),
            refresh_store=store,
            refresh_grace_seconds=0,
        )

    auth = MCPAuth(
        base_url="https://mcp.example.com",
        signing_keys="k" * 40,
        identity_provider=FakeIdentityProvider(),
        policy=AllowAll(),
        refresh_store=store,
    )
    assert auth.refresh_grace_seconds == 30


async def test_firestore_retry_exhaustion_and_error_branches():
    """#22: cover Firestore beginTransaction/get/commit retry exhaustion and invalid family IDs."""
    # Invalid family_id in InMemory and Firestore stores.
    mem = InMemoryRefreshTokenStore()
    with pytest.raises(ValueError, match="Invalid refresh token family ID"):
        await mem.create_family(family_id="bad/id", client_id="c", jti="j1", expires_at=9_999_999_999)
    assert (
        await mem.rotate_family(
            family_id="bad/id", client_id="c", presented_jti="j1", new_jti="j2", expires_at=9_999_999_999
        )
    ).outcome == "unknown"
    await mem.revoke_family(family_id="bad/id")

    # Firestore beginTransaction 503 retry exhaustion and invalid JSON response.
    store_503 = FirestoreRefreshTokenStore(
        project_id="proj",
        token_provider=lambda: "tok",
        transport=httpx.MockTransport(lambda _r: httpx.Response(503, text="busy")),
        max_tx_retries=2,
    )
    with pytest.raises(RefreshTokenStoreError, match="start Firestore transaction"):
        await store_503.rotate_family(
            family_id="fam_12345678", client_id="c", presented_jti="j1", new_jti="j2", expires_at=9_999_999_999
        )

    store_bad_json = FirestoreRefreshTokenStore(
        project_id="proj",
        token_provider=lambda: "tok",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="not-json")),
        max_tx_retries=1,
    )
    with pytest.raises(RefreshTokenStoreError, match="Invalid Firestore beginTransaction"):
        await store_bad_json.rotate_family(
            family_id="fam_12345678", client_id="c", presented_jti="j1", new_jti="j2", expires_at=9_999_999_999
        )

    # Firestore get 503 retry -> success + commit 503 retry exhaustion + network error exhaustion.
    mode = ["get_503"]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith(":beginTransaction"):
            return httpx.Response(200, json={"transaction": "tx-1"})
        if req.url.path.endswith(":rollback"):
            raise httpx.ConnectError("rollback failed")
        if req.method == "GET":
            if mode[0] == "get_503":
                return httpx.Response(503, text="read busy")
            return httpx.Response(
                200,
                json={
                    "fields": {
                        "client_id": {"stringValue": "c"},
                        "current_jti": {"stringValue": "j1"},
                        "revoked": {"booleanValue": False},
                        "expires_at": {"integerValue": "2000000000"},
                    }
                },
            )
        if req.url.path.endswith(":commit"):
            if mode[0] == "commit_503":
                return httpx.Response(503, text="commit busy")
            raise httpx.ConnectError("net down")
        return httpx.Response(404)

    store_err = FirestoreRefreshTokenStore(
        project_id="proj",
        token_provider=lambda: "tok",
        transport=httpx.MockTransport(handler),
        clock=lambda: 1_700_000_000.0,
        max_tx_retries=2,
    )
    with pytest.raises(RefreshTokenStoreError):
        await store_err.rotate_family(
            family_id="fam_12345678", client_id="c", presented_jti="j1", new_jti="j2", expires_at=2_000_000_000
        )
    mode[0] = "commit_503"
    with pytest.raises(RefreshTokenStoreError, match="commit refresh token rotation"):
        await store_err.rotate_family(
            family_id="fam_12345678", client_id="c", presented_jti="j1", new_jti="j2", expires_at=2_000_000_000
        )
    mode[0] = "commit_net"
    with pytest.raises(RefreshTokenStoreError, match="rotate refresh token family"):
        await store_err.rotate_family(
            family_id="fam_12345678", client_id="c", presented_jti="j1", new_jti="j2", expires_at=2_000_000_000
        )

    # create_family network error and invalid family_id.
    with pytest.raises(ValueError, match="Invalid refresh token family ID"):
        await store_err.create_family(family_id="bad/id", client_id="c", jti="j1", expires_at=2_000_000_000)
    with pytest.raises(RefreshTokenStoreError, match="persist refresh token family"):
        await store_err.create_family(family_id="fam_12345678", client_id="c", jti="j1", expires_at=2_000_000_000)
    assert (
        await store_err.rotate_family(
            family_id="bad/id", client_id="c", presented_jti="j1", new_jti="j2", expires_at=2_000_000_000
        )
    ).outcome == "unknown"
    await store_err.revoke_family(family_id="bad/id")
