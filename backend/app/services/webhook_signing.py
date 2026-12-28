"""Signed outgoing webhooks (#4144).

A webhook notification provider may have a signing secret. When it has one,
every delivery carries:

* ``X-Bambuddy-Event-Id``: one id per event, the same on every attempt to
  deliver it, so a receiver can drop a repeat;
* ``X-Bambuddy-Timestamp``: Unix seconds when the attempt was sent;
* ``X-Bambuddy-Signature``: ``v1=`` and the hex HMAC-SHA256 of
  ``"{timestamp}.{raw body}"`` with the secret.

A receiver recomputes the HMAC over the raw body it received, compares it in
constant time, and refuses a timestamp more than a few minutes old.

The secret is made here, shown once, and stored encrypted like the TOTP and
OIDC secrets (``core.encryption``). It never goes into a log or a response
after the one that created it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import uuid
from typing import Any

from backend.app.core.encryption import mfa_decrypt, mfa_encrypt

SECRET_PREFIX = "whsec_"
EVENT_ID_HEADER = "X-Bambuddy-Event-Id"
TIMESTAMP_HEADER = "X-Bambuddy-Timestamp"
SIGNATURE_HEADER = "X-Bambuddy-Signature"
SIGNATURE_VERSION = "v1"


def generate_secret() -> str:
    """A new signing secret: 256 random bits, recognisable by its prefix."""
    return SECRET_PREFIX + secrets.token_urlsafe(32)


def new_event_id() -> str:
    return str(uuid.uuid4())


def encrypt_secret(secret: str) -> str:
    return mfa_encrypt(secret)


def decrypt_secret(stored: str | None) -> str | None:
    if not isinstance(stored, str) or not stored:
        return None
    return mfa_decrypt(stored)


def encode_body(payload: dict[str, Any]) -> bytes:
    """The exact bytes sent and signed. Compact JSON in UTF-8, as httpx sends
    ``json=``, so a signed delivery reads like an unsigned one."""
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def compute_signature(secret: str, timestamp: int, body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"{SIGNATURE_VERSION}={digest}"


def signature_headers(secret: str, event_id: str, body: bytes, timestamp: int | None = None) -> dict[str, str]:
    """The three headers for one delivery attempt."""
    ts = int(time.time()) if timestamp is None else timestamp
    return {
        EVENT_ID_HEADER: event_id,
        TIMESTAMP_HEADER: str(ts),
        SIGNATURE_HEADER: compute_signature(secret, ts, body),
    }


def verify_signature(
    secret: str,
    body: bytes,
    timestamp: str,
    signature: str,
    tolerance_seconds: int = 300,
    now: int | None = None,
) -> bool:
    """What a receiver does, here for the tests and as the reference for the docs."""
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    current = int(time.time()) if now is None else now
    if abs(current - ts) > tolerance_seconds:
        return False
    return hmac.compare_digest(compute_signature(secret, ts, body), signature)
