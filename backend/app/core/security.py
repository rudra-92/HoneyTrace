"""Cryptographic helpers for generating and hashing synthetic HoneyTrace honeytokens."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

from app.core.config import get_settings

SYNTHETIC_HONEYTOKEN_PREFIX = "htk_sim_"
TOKEN_RANDOM_BYTES = 20
_SYNTHETIC_TOKEN_RE = re.compile(rf"^{re.escape(SYNTHETIC_HONEYTOKEN_PREFIX)}[0-9a-f]{{40}}$")


@dataclass(frozen=True)
class GeneratedHoneytoken:
    """Server-generated synthetic honeytoken bundle returned only at creation time."""

    token: str
    token_hash: str
    token_hint: str

    def __repr__(self) -> str:
        """Mask secret material in representations to prevent accidental log exposure."""
        return f"GeneratedHoneytoken(token_hint={self.token_hint!r})"


def _resolve_hmac_key(secret: str | bytes | None) -> bytes:
    if secret is None:
        key_str = get_settings().honeytoken_hmac_secret
        return key_str.encode("utf-8")
    if isinstance(secret, bytes):
        if not secret:
            raise ValueError("HMAC secret must not be empty.")
        return secret
    if isinstance(secret, str):
        cleaned = secret.strip()
        if not cleaned:
            raise ValueError("HMAC secret must not be empty.")
        return cleaned.encode("utf-8")
    raise TypeError("HMAC secret must be str, bytes, or None.")


def is_synthetic_honeytoken(value: object) -> bool:
    """Return True if value matches HoneyTrace's server-generated synthetic token format."""
    if not isinstance(value, str):
        return False
    return bool(_SYNTHETIC_TOKEN_RE.fullmatch(value.strip()))


def build_token_hint(raw_token: str) -> str:
    """Build a non-sensitive display hint showing only synthetic prefix and trailing 4 chars."""
    if not isinstance(raw_token, str) or not raw_token.strip():
        raise ValueError("Token must be a non-empty string.")
    cleaned = raw_token.strip()
    suffix = cleaned[-4:] if len(cleaned) >= 4 else cleaned
    if cleaned.startswith(SYNTHETIC_HONEYTOKEN_PREFIX):
        return f"{SYNTHETIC_HONEYTOKEN_PREFIX}****{suffix}"
    return f"****{suffix}"


def hash_honeytoken(raw_token: str, *, secret: str | bytes | None = None) -> str:
    """Compute a deterministic HMAC-SHA256 hex digest for a honeytoken."""
    if not isinstance(raw_token, str) or not raw_token.strip():
        raise ValueError("Token must be a non-empty string.")
    key_bytes = _resolve_hmac_key(secret)
    return hmac.new(key_bytes, raw_token.strip().encode("utf-8"), hashlib.sha256).hexdigest()


def verify_honeytoken(
    raw_token: str,
    expected_hash: str,
    *,
    secret: str | bytes | None = None,
) -> bool:
    """Constant-time verification of a candidate token against a stored HMAC-SHA256 hash."""
    if not isinstance(raw_token, str) or not raw_token.strip():
        return False
    if not isinstance(expected_hash, str) or not expected_hash.strip():
        return False
    computed = hash_honeytoken(raw_token, secret=secret)
    return hmac.compare_digest(computed, expected_hash.strip().lower())


def generate_synthetic_honeytoken(*, secret: str | bytes | None = None) -> GeneratedHoneytoken:
    """Generate a CSPRNG synthetic honeytoken, its HMAC-SHA256 hash, and a safe hint."""
    raw_token = f"{SYNTHETIC_HONEYTOKEN_PREFIX}{secrets.token_hex(TOKEN_RANDOM_BYTES)}"
    token_hash = hash_honeytoken(raw_token, secret=secret)
    token_hint = build_token_hint(raw_token)
    return GeneratedHoneytoken(
        token=raw_token,
        token_hash=token_hash,
        token_hint=token_hint,
    )
