"""Pluggable ``AccessPolicy`` protocol, built-in policies, and boolean combinators."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Iterable, Mapping
from contextvars import ContextVar
from typing import Any, Protocol

import anyio

from altissimo.mcp_auth.types import Identity, PolicyDecision, PolicyUnavailableError, SyncRunner

PolicyResult = bool | PolicyDecision
PolicyCallable = Callable[[Identity], PolicyResult | Awaitable[PolicyResult]]

_UNSET: Any = object()

#: Internal hook populated by MCPAuth so sync CallablePolicy functions run via the configured sync_runner.
_CURRENT_SYNC_RUNNER: ContextVar[SyncRunner | None] = ContextVar("_mcp_auth_sync_runner", default=None)


def normalize_policy_result(result: PolicyResult) -> PolicyDecision:
    """Convert a ``bool | PolicyDecision`` return value into a ``PolicyDecision``."""
    if isinstance(result, PolicyDecision):
        return result
    if isinstance(result, bool):
        return PolicyDecision(allowed=result)
    raise TypeError(f"AccessPolicy must return bool or PolicyDecision, got {type(result).__name__}")


async def _run_sync(fn: Callable[[], Any]) -> Any:
    runner = _CURRENT_SYNC_RUNNER.get()
    if runner is not None:
        result = runner(fn)
        if inspect.isawaitable(result):
            return await result
        if callable(result):
            awaited = result()
            if inspect.isawaitable(awaited):
                return await awaited
            return awaited
        return result
    return await anyio.to_thread.run_sync(fn)


def _is_skipped_hook(policy: AccessPolicy, method: str) -> bool:
    if not isinstance(policy, CallablePolicy):
        return False
    if method == "check_refresh":
        return policy._on_refresh is None
    if method == "check_access":
        return policy._on_access is None
    return False


class AccessPolicy(Protocol):
    """Authorization policy evaluated on sign-in, token refresh, and optionally access-token load."""

    async def check_sign_in(self, identity: Identity) -> PolicyResult:
        """Evaluate whether ``identity`` may complete sign-in."""
        ...

    async def check_refresh(self, identity: Identity) -> PolicyResult:
        """Evaluate whether ``identity`` may refresh tokens (recomputes ``extra_claims``)."""
        ...

    async def check_access(self, identity: Identity) -> PolicyResult:
        """Evaluate whether an already-minted access token remains authorized."""
        ...


class _CombinablePolicy:
    """Mixin adding ``&`` (``AllOf``) and ``|`` (``AnyOf``) combinators to policies."""

    async def check_sign_in(self, identity: Identity) -> PolicyResult:
        raise NotImplementedError

    async def check_refresh(self, identity: Identity) -> PolicyResult:
        raise NotImplementedError

    async def check_access(self, identity: Identity) -> PolicyResult:
        raise NotImplementedError

    def __and__(self, other: AccessPolicy) -> AllOf:
        return AllOf(self, other)

    def __or__(self, other: AccessPolicy) -> AnyOf:
        return AnyOf(self, other)


class AllowAll(_CombinablePolicy):
    """Allow any authenticated identity, optionally requiring a verified email."""

    def __init__(self, *, require_verified_email: bool = True) -> None:
        self.require_verified_email = require_verified_email

    def _check(self, identity: Identity) -> PolicyDecision:
        if self.require_verified_email and not identity.email_verified:
            return PolicyDecision(allowed=False, reason="A verified email address is required")
        return PolicyDecision(allowed=True)

    async def check_sign_in(self, identity: Identity) -> PolicyDecision:
        return self._check(identity)

    async def check_refresh(self, identity: Identity) -> PolicyDecision:
        return self._check(identity)

    async def check_access(self, identity: Identity) -> PolicyDecision:
        return self._check(identity)


class AllowEmails(_CombinablePolicy):
    """Allow only specific email addresses, with optional immutable ``subject`` pinning.

    Enforced in O(1) memory on sign-in, refresh, AND every access-token load.

    Args:
        emails: Permitted email addresses (case-insensitive).
        allowed_subs: Optional immutable upstream ``subject`` IDs to pin alongside emails.
        require_verified_email: Require ``identity.email_verified is True`` (default ``True``).
        log_subject_when_unpinned: When ``allowed_subs`` is empty, log ``subject=<id>`` on
            approved sign-in so operators can copy their subject ID into ``ALLOWED_SUBS``.
    """

    def __init__(
        self,
        emails: Iterable[str],
        *,
        allowed_subs: Iterable[str] = (),
        require_verified_email: bool = True,
        log_subject_when_unpinned: bool = True,
    ) -> None:
        cleaned_emails = frozenset(e.strip().lower() for e in emails if isinstance(e, str) and e.strip())
        if not cleaned_emails:
            raise ValueError("AllowEmails requires at least one email address")
        self.emails: frozenset[str] = cleaned_emails
        self.allowed_subs: frozenset[str] = frozenset(
            s.strip() for s in allowed_subs if isinstance(s, str) and s.strip()
        )
        self.require_verified_email = require_verified_email
        self.log_subject_when_unpinned = log_subject_when_unpinned

    @property
    def should_log_unpinned_subject(self) -> bool:
        """Return True when sign-in should log the approved ``subject`` for operator pinning."""
        return self.log_subject_when_unpinned and not self.allowed_subs

    def _check(self, identity: Identity) -> PolicyDecision:
        if self.require_verified_email and not identity.email_verified:
            return PolicyDecision(allowed=False, reason="A verified email address is required")
        if not identity.email or identity.email not in self.emails:
            return PolicyDecision(allowed=False, reason="This account is not authorized for this server")
        if self.allowed_subs and identity.subject not in self.allowed_subs:
            return PolicyDecision(allowed=False, reason="This account is not authorized for this server")
        return PolicyDecision(allowed=True)

    async def check_sign_in(self, identity: Identity) -> PolicyDecision:
        return self._check(identity)

    async def check_refresh(self, identity: Identity) -> PolicyDecision:
        return self._check(identity)

    async def check_access(self, identity: Identity) -> PolicyDecision:
        return self._check(identity)


class AllowDomains(_CombinablePolicy):
    """Allow accounts whose verified email belongs to one of the configured domains.

    Args:
        domains: Permitted email domains (for example ``["example.com"]``).
        require_matching_hd: When ``True`` (default), also require ``identity.domain == email_domain``
            (guards against consumer accounts matching a Workspace domain).
        require_verified_email: Require ``identity.email_verified is True`` (default ``True``).
    """

    def __init__(
        self,
        domains: Iterable[str],
        *,
        require_matching_hd: bool = True,
        require_verified_email: bool = True,
    ) -> None:
        cleaned = frozenset(d.strip().lower().lstrip("@") for d in domains if isinstance(d, str) and d.strip())
        if not cleaned:
            raise ValueError("AllowDomains requires at least one domain")
        self.domains: frozenset[str] = cleaned
        self.require_matching_hd = require_matching_hd
        self.require_verified_email = require_verified_email

    def _check(self, identity: Identity) -> PolicyDecision:
        if self.require_verified_email and not identity.email_verified:
            return PolicyDecision(allowed=False, reason="A verified email address is required")
        if not identity.email or "@" not in identity.email:
            return PolicyDecision(allowed=False, reason="Account email is missing")
        email_domain = identity.email.rsplit("@", 1)[1]
        if email_domain not in self.domains:
            return PolicyDecision(allowed=False, reason="Account domain is not authorized for this server")
        if self.require_matching_hd and identity.domain != email_domain:
            return PolicyDecision(allowed=False, reason="Account hosted domain does not match")
        return PolicyDecision(allowed=True)

    async def check_sign_in(self, identity: Identity) -> PolicyDecision:
        return self._check(identity)

    async def check_refresh(self, identity: Identity) -> PolicyDecision:
        return self._check(identity)

    async def check_access(self, identity: Identity) -> PolicyDecision:
        return self._check(identity)


class CallablePolicy(_CombinablePolicy):
    """Policy delegating to a sync or async callable returning ``bool | PolicyDecision``.

    Synchronous callables are executed via the configured ``MCPAuth(sync_runner=...)``
    (defaulting to ``anyio.to_thread.run_sync``) and never run directly on the event loop.

    When returning ``PolicyDecision(allowed=False, reason=...)``, note that ``reason`` is sent to
    the OAuth client as ``error_description`` (on sign-in ``access_denied`` redirects and refresh
    ``invalid_grant`` responses) and may be shown to the person signing in. Log internal lookup
    details yourself and keep ``reason`` safe and user-facing (or omit it for the default message).

    Args:
        fn: Callable evaluated on sign-in (and on refresh unless ``on_refresh`` is specified).
        on_refresh: Optional callable for refresh checks; defaults to ``fn``. Pass ``None`` to
            skip dynamic checks on refresh.
        on_access: Optional callable for every access-token load; defaults to ``None`` (skipped,
            bounding revocation latency to ``access_token_ttl`` without per-request I/O).
    """

    def __init__(
        self,
        fn: PolicyCallable,
        *,
        on_refresh: PolicyCallable | None = _UNSET,
        on_access: PolicyCallable | None = None,
    ) -> None:
        self._on_sign_in = fn
        self._on_refresh: PolicyCallable | None = fn if on_refresh is _UNSET else on_refresh
        self._on_access = on_access

    async def _invoke(self, fn: PolicyCallable | None, identity: Identity) -> PolicyDecision:
        if fn is None:
            return PolicyDecision(allowed=True)
        if inspect.iscoroutinefunction(fn):
            raw = await fn(identity)
        else:
            raw = await _run_sync(lambda: fn(identity))
            if inspect.isawaitable(raw):
                raw = await raw
        return normalize_policy_result(raw)

    async def check_sign_in(self, identity: Identity) -> PolicyDecision:
        return await self._invoke(self._on_sign_in, identity)

    async def check_refresh(self, identity: Identity) -> PolicyDecision:
        return await self._invoke(self._on_refresh, identity)

    async def check_access(self, identity: Identity) -> PolicyDecision:
        return await self._invoke(self._on_access, identity)


def _merge_extra_claims(decisions: list[PolicyDecision]) -> Mapping[str, Any] | None:
    merged: dict[str, Any] = {}
    has_claims = False
    for decision in decisions:
        if decision.extra_claims is not None:
            has_claims = True
            merged.update(decision.extra_claims)
    return merged if has_claims else None


def _intersect_scopes(decisions: list[PolicyDecision]) -> tuple[str, ...] | None:
    scope_lists = [d.scopes for d in decisions if d.scopes is not None]
    if not scope_lists:
        return None
    result = list(scope_lists[0])
    for other in scope_lists[1:]:
        allowed = set(other)
        result = [s for s in result if s in allowed]
    return tuple(result)


class AllOf(_CombinablePolicy):
    """Policy combinator that allows an identity only if every child policy allows it."""

    def __init__(self, *policies: AccessPolicy) -> None:
        if not policies:
            raise ValueError("AllOf requires at least one policy")
        self.policies: tuple[AccessPolicy, ...] = tuple(policies)

    async def _evaluate(self, method: str, identity: Identity) -> PolicyDecision:
        decisions: list[PolicyDecision] = []
        for policy in self.policies:
            if _is_skipped_hook(policy, method):
                continue
            fn = getattr(policy, method)
            decision = normalize_policy_result(await fn(identity))
            if not decision.allowed:
                return decision
            decisions.append(decision)
        return PolicyDecision(
            allowed=True,
            scopes=_intersect_scopes(decisions),
            extra_claims=_merge_extra_claims(decisions),
        )

    async def check_sign_in(self, identity: Identity) -> PolicyDecision:
        return await self._evaluate("check_sign_in", identity)

    async def check_refresh(self, identity: Identity) -> PolicyDecision:
        return await self._evaluate("check_refresh", identity)

    async def check_access(self, identity: Identity) -> PolicyDecision:
        return await self._evaluate("check_access", identity)


class AnyOf(_CombinablePolicy):
    """Policy combinator that allows an identity if any child policy allows it."""

    def __init__(self, *policies: AccessPolicy) -> None:
        if not policies:
            raise ValueError("AnyOf requires at least one policy")
        self.policies: tuple[AccessPolicy, ...] = tuple(policies)

    async def _evaluate(self, method: str, identity: Identity) -> PolicyDecision:
        participating = [p for p in self.policies if not _is_skipped_hook(p, method)]
        if not participating:
            return PolicyDecision(allowed=True)
        last_denial: PolicyDecision | None = None
        first_outage: PolicyUnavailableError | None = None
        for policy in participating:
            fn = getattr(policy, method)
            try:
                decision = normalize_policy_result(await fn(identity))
            except PolicyUnavailableError as err:
                if first_outage is None:
                    first_outage = err
                continue
            if decision.allowed:
                return decision
            last_denial = decision
        if first_outage is not None:
            raise first_outage
        return last_denial or PolicyDecision(allowed=False, reason="Account is not authorized")

    async def check_sign_in(self, identity: Identity) -> PolicyDecision:
        return await self._evaluate("check_sign_in", identity)

    async def check_refresh(self, identity: Identity) -> PolicyDecision:
        return await self._evaluate("check_refresh", identity)

    async def check_access(self, identity: Identity) -> PolicyDecision:
        return await self._evaluate("check_access", identity)
