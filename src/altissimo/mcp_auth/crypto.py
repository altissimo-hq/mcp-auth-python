"""HKDF-SHA256 key derivation, multi-key JWT signing/verification, and PII-free log hashing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import secrets
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

import jwt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from altissimo.mcp_auth.types import TokenSizeError

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

MIN_SIGNING_KEY_BYTES = 32
KEY_GENERATION_HINT = 'python -c "import secrets; print(secrets.token_urlsafe(48))"'

_JWT_ALG = "HS256"
_SEALED_VERSION = "v1"
_SEALED_NONCE_BYTES = 12
_HKDF_SALT = b"altissimo.mcp_auth.hkdf.v1"

KeyPurpose = Literal[
    "client",
    "client_secret",
    "consent",
    "signin_state",
    "code",
    "access",
    "refresh",
    "csrf",
    "browser_binding",
    "log_hmac",
    "kid",
]


def hkdf_sha256(ikm: bytes, *, info: bytes, salt: bytes = _HKDF_SALT, length: int = 32) -> bytes:
    """Derive a domain-separated subkey using RFC 5869 HKDF-SHA256."""
    hash_len = hashlib.sha256().digest_size
    if length <= 0 or length > 255 * hash_len:
        raise ValueError(f"Invalid HKDF output length: {length}")
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    blocks = math.ceil(length / hash_len)
    okm = bytearray()
    prev = b""
    for counter in range(1, blocks + 1):
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(prev)
    return bytes(okm[:length])


def _derive_subkey(raw_key: bytes, purpose: KeyPurpose) -> bytes:
    return hkdf_sha256(raw_key, info=f"altissimo.mcp_auth:{purpose}".encode("ascii"), length=32)


def _compute_kid(raw_key: bytes) -> str:
    return _derive_subkey(raw_key, "kid").hex()[:16]


def client_id_digest(client_id: str) -> str:
    """Return a compact, URL-safe SHA-256 digest binding a token to ``client_id``."""
    return base64.urlsafe_b64encode(hashlib.sha256(client_id.encode("utf-8")).digest()).rstrip(b"=").decode("ascii")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes | None:
    if not encoded:
        return None
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode(encoded + padding)
    except ValueError:
        return None


def validate_signing_key(key: str, *, name: str = "signing_key") -> bytes:
    """Validate signing key entropy (>=32 UTF-8 bytes) and return raw UTF-8 bytes.

    Raises:
        ValueError: if the key is not a string or is shorter than ``MIN_SIGNING_KEY_BYTES``.
    """
    if not isinstance(key, str):
        raise ValueError(f"{name} must be a string")
    raw = key.encode("utf-8")
    if len(raw) < MIN_SIGNING_KEY_BYTES:
        raise ValueError(
            f"{name} must be at least {MIN_SIGNING_KEY_BYTES} UTF-8 bytes (generate one with: {KEY_GENERATION_HINT})."
        )
    return raw


def email_log_id(email: str | None, signing_key: str) -> str:
    """Return a 12-character keyed HKDF/HMAC identifier for logging an email address.

    Normalizes ``email`` by stripping whitespace and lowercasing before computing
    HMAC-SHA256 with the HKDF-derived ``log_hmac`` subkey of ``signing_key``.
    Returns ``"<missing>"`` when ``email`` is empty or ``None``.

    Args:
        email: Email address to hash, or ``None``.
        signing_key: Primary signing key used by the MCP server.

    Returns:
        A 12-character hexadecimal digest, or ``"<missing>"`` when ``email`` is empty.
    """
    if not email or not email.strip():
        return "<missing>"
    raw_key = validate_signing_key(signing_key, name="signing_key")
    subkey = _derive_subkey(raw_key, "log_hmac")
    return hmac.new(subkey, email.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()[:12]


@dataclass(frozen=True)
class KeyEntry:
    """One validated signing key and its cached HKDF subkeys."""

    kid: str
    raw_key: str
    raw_bytes: bytes
    _subkeys: dict[KeyPurpose, bytes] = field(default_factory=dict, repr=False, compare=False, hash=False)

    def subkey(self, purpose: KeyPurpose) -> bytes:
        cached = self._subkeys.get(purpose)
        if cached is None:
            cached = _derive_subkey(self.raw_bytes, purpose)
            self._subkeys[purpose] = cached
        return cached


class KeyRing:
    """Multi-key ring supporting zero-downtime key rotation and HKDF subkey separation."""

    def __init__(self, signing_keys: str | Sequence[str], *, clock: Callable[[], float] | None = None) -> None:
        raw_list = [signing_keys] if isinstance(signing_keys, str) else list(signing_keys)
        if not raw_list:
            raise ValueError(
                f"At least one signing key (>= {MIN_SIGNING_KEY_BYTES} bytes) is required "
                f"(generate one with: {KEY_GENERATION_HINT})."
            )

        entries: list[KeyEntry] = []
        seen_kids: set[str] = set()
        for idx, raw_key in enumerate(raw_list):
            label = "signing_key" if len(raw_list) == 1 else f"signing_keys[{idx}]"
            raw_bytes = validate_signing_key(raw_key, name=label)
            kid = _compute_kid(raw_bytes)
            if kid in seen_kids:
                continue
            seen_kids.add(kid)
            entries.append(KeyEntry(kid=kid, raw_key=raw_key, raw_bytes=raw_bytes))

        self._entries: tuple[KeyEntry, ...] = tuple(entries)
        self._by_kid: Mapping[str, KeyEntry] = {entry.kid: entry for entry in self._entries}
        self._clock = clock or time.time

    @property
    def primary(self) -> KeyEntry:
        """Primary key used to sign all newly minted artifacts."""
        return self._entries[0]

    @property
    def entries(self) -> tuple[KeyEntry, ...]:
        """All active verification keys in priority order."""
        return self._entries

    def email_log_id(self, email: str | None) -> str:
        """Compute the 12-character keyed email hash using the primary signing key."""
        if not email or not email.strip():
            return "<missing>"
        subkey = self.primary.subkey("log_hmac")
        return hmac.new(subkey, email.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()[:12]

    def derive_client_secret(self, client_id: str, *, key_entry: KeyEntry | None = None) -> str:
        """Derive a deterministic confidential DCR client_secret bound to ``key_entry``."""
        entry = key_entry or self.primary
        return hmac.new(entry.subkey("client_secret"), client_id.encode("utf-8"), hashlib.sha256).hexdigest()

    def hash_binding(self, purpose: Literal["csrf", "browser_binding"], value: str) -> str:
        """Hash a cookie binding token with the primary key's domain-separated subkey."""
        return hmac.new(self.primary.subkey(purpose), value.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_binding(self, purpose: Literal["csrf", "browser_binding"], value: str, expected_digest: str) -> bool:
        """Verify a cookie binding digest against any active key in the ring."""
        if not value or not expected_digest:
            return False
        raw_val = value.encode("utf-8")
        for entry in self._entries:
            candidate = hmac.new(entry.subkey(purpose), raw_val, hashlib.sha256).hexdigest()
            if hmac.compare_digest(candidate, expected_digest):
                return True
        return False

    def encode_jwt(
        self,
        payload: Mapping[str, Any],
        *,
        purpose: KeyPurpose,
        issuer: str,
        ttl_seconds: int | None = None,
        audience: str | None = None,
        jti: str | None = None,
        now: int | None = None,
        max_bytes: int | None = None,
    ) -> str:
        """Encode an HS256 JWT signed with the primary key's HKDF subkey and ``kid`` header."""
        issued_at = int(self._clock()) if now is None else now
        claims: dict[str, Any] = {
            **payload,
            "iss": issuer,
            "typ": f"mcp_auth_{purpose}",
            "iat": issued_at,
            "jti": jti if jti is not None else secrets.token_urlsafe(24),
        }
        if ttl_seconds is not None:
            claims["exp"] = issued_at + ttl_seconds
        if audience is not None:
            claims["aud"] = audience

        token = jwt.encode(
            claims,
            self.primary.subkey(purpose),
            algorithm=_JWT_ALG,
            headers={"kid": self.primary.kid},
        )
        if max_bytes is not None and len(token.encode("ascii")) > max_bytes:
            raise TokenSizeError(f"Encoded {purpose} JWT exceeds maximum size of {max_bytes} bytes")
        return token

    def decode_jwt(
        self,
        token: str,
        *,
        purpose: KeyPurpose,
        issuer: str,
        audience: str | None = None,
        require_exp: bool = True,
        now: int | None = None,
    ) -> tuple[dict[str, Any], KeyEntry] | None:
        """Verify a JWT using its ``kid`` header and return ``(claims, verifying_key)`` or ``None``."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            return None

        if header.get("alg") != _JWT_ALG:
            return None

        kid = header.get("kid")
        if kid is not None:
            if not isinstance(kid, str) or kid not in self._by_kid:
                return None
            candidates: tuple[KeyEntry, ...] = (self._by_kid[kid],)
        else:
            candidates = self._entries

        required_claims = ["iss", "typ", "iat", "exp"] if require_exp else ["iss", "typ", "iat"]
        expected_typ = f"mcp_auth_{purpose}"
        current_time = int(self._clock()) if now is None else now

        for entry in candidates:
            try:
                claims: dict[str, Any] = jwt.decode(
                    token,
                    entry.subkey(purpose),
                    algorithms=[_JWT_ALG],
                    issuer=issuer,
                    audience=audience,
                    options={
                        "require": required_claims,
                        "verify_aud": audience is not None,
                        "verify_exp": False,
                        "verify_iat": False,
                    },
                )
            except jwt.PyJWTError:
                continue

            if claims.get("typ") != expected_typ:
                return None

            if require_exp or "exp" in claims:
                exp = claims.get("exp")
                if not isinstance(exp, (int, float)) or isinstance(exp, bool) or current_time >= exp:
                    return None

            return claims, entry

        return None

    def seal_token(
        self,
        payload: Mapping[str, Any],
        *,
        purpose: KeyPurpose,
        issuer: str,
        ttl_seconds: int | None = None,
        jti: str | None = None,
        now: int | None = None,
        max_bytes: int | None = None,
    ) -> str:
        """Encrypt and authenticate ``payload`` with AES-256-GCM using the primary key's HKDF subkey."""
        issued_at = int(self._clock()) if now is None else now
        claims: dict[str, Any] = {
            **payload,
            "iss": issuer,
            "typ": f"mcp_auth_{purpose}",
            "iat": issued_at,
            "jti": jti if jti is not None else secrets.token_urlsafe(24),
        }
        if ttl_seconds is not None:
            claims["exp"] = issued_at + ttl_seconds

        entry = self.primary
        nonce = secrets.token_bytes(_SEALED_NONCE_BYTES)
        aad = f"altissimo.mcp_auth:{_SEALED_VERSION}:{purpose}:{issuer}:{entry.kid}".encode()
        plaintext = json.dumps(claims, separators=(",", ":")).encode("utf-8")
        ciphertext = AESGCM(entry.subkey(purpose)).encrypt(nonce, plaintext, aad)
        token = f"{_SEALED_VERSION}.{entry.kid}.{_b64url_encode(nonce + ciphertext)}"
        if max_bytes is not None and len(token.encode("ascii")) > max_bytes:
            raise TokenSizeError(f"Encoded {purpose} token exceeds maximum size of {max_bytes} bytes")
        return token

    def open_token(
        self,
        token: str,
        *,
        purpose: KeyPurpose,
        issuer: str,
        require_exp: bool = True,
        now: int | None = None,
    ) -> tuple[dict[str, Any], KeyEntry] | None:
        """Decrypt and verify a token produced by ``seal_token`` using its ``kid`` segment."""
        parts = token.split(".")
        if len(parts) != 3:
            return None
        version, kid, encoded_blob = parts
        if version != _SEALED_VERSION or kid not in self._by_kid:
            return None
        blob = _b64url_decode(encoded_blob)
        if blob is None or len(blob) <= _SEALED_NONCE_BYTES + 16:
            return None

        entry = self._by_kid[kid]
        nonce = blob[:_SEALED_NONCE_BYTES]
        ciphertext = blob[_SEALED_NONCE_BYTES:]
        aad = f"altissimo.mcp_auth:{_SEALED_VERSION}:{purpose}:{issuer}:{kid}".encode()
        try:
            plaintext = AESGCM(entry.subkey(purpose)).decrypt(nonce, ciphertext, aad)
            claims = json.loads(plaintext.decode("utf-8"))
        except (InvalidTag, ValueError, UnicodeDecodeError):
            return None

        if not isinstance(claims, dict):
            return None
        if claims.get("iss") != issuer or claims.get("typ") != f"mcp_auth_{purpose}":
            return None
        iat = claims.get("iat")
        if not isinstance(iat, (int, float)) or isinstance(iat, bool):
            return None

        current_time = int(self._clock()) if now is None else now
        if require_exp or "exp" in claims:
            exp = claims.get("exp")
            if not isinstance(exp, (int, float)) or isinstance(exp, bool) or current_time >= exp:
                return None

        return claims, entry
