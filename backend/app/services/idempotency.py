"""Idempotency-Key support for the routes that create queue jobs (#4143).

A client that sends ``Idempotency-Key: <key>`` on ``POST /queue/``,
``POST /queue/batches`` or ``POST /webhook/queue/add`` may send the same request
again, after a timeout or a dropped connection, without queueing the print a
second time:

* The first request with a key reserves it, runs as usual and stores its
  response with the key.
* A repeat within 24 hours (same caller, same key, same request) answers with
  the stored response: status 200, the same ids, and the header
  ``Idempotent-Replayed: true``. Nothing is created.
* The same key with a different request (another body or another of the three
  endpoints) is refused with 422.
* A repeat while the first request is still running is refused with 409 and
  ``Retry-After``; it is safe to retry it.
* A request that fails stores nothing: the key is released and can be sent
  again with a corrected request.

Keys are per caller: per API key, per signed-in user, or one shared space with
authentication off. Without the header nothing changes.

Two concurrent requests with the same key cannot both create: the key is
reserved (committed) before the route does any work, under a unique index on
caller and key, and the request that loses the insert answers from the row of
the one that won.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any

from fastapi import Depends, Header, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.auth import get_current_user_optional, security, validated_api_key_from_request
from backend.app.core.database import get_db
from backend.app.models.idempotency_key import IdempotencyKey

logger = logging.getLogger(__name__)

IDEMPOTENCY_HEADER = "Idempotency-Key"
REPLAYED_HEADER = "Idempotent-Replayed"
# How long a key answers with its first response. After that the key is free.
RETENTION = timedelta(hours=24)
# A key reserved this long ago without a response belongs to a request that
# never finished (the server stopped mid-request): say so instead of "retry".
_STALE_RESERVATION = timedelta(minutes=10)
MAX_KEY_LENGTH = 255


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@dataclass
class IdempotentRequest:
    """A request carrying an Idempotency-Key, from :func:`idempotent_request`."""

    key: str
    scope: str
    db: AsyncSession
    row_id: int | None = None
    completed: bool = False


def _valid_key(raw: str) -> str:
    key = raw.strip()
    if not key or len(key) > MAX_KEY_LENGTH or not key.isascii() or not key.isprintable():
        raise HTTPException(
            status_code=400,
            detail=f"{IDEMPOTENCY_HEADER} must be 1 to {MAX_KEY_LENGTH} printable ASCII characters",
        )
    return key


async def _caller_scope(credentials: HTTPAuthorizationCredentials | None, x_api_key: str | None) -> str:
    """Whose keys a key is checked against: the API key, the user, or nobody.

    The route's own permission dependency has already turned away bad
    credentials when auth is on; with auth off a request may carry a stale or
    unknown credential, and is then simply anonymous.
    """
    try:
        api_key = await validated_api_key_from_request(credentials, x_api_key)
    except HTTPException:
        api_key = None
    if api_key is not None:
        return f"api_key:{api_key.id}"
    if credentials is not None:
        try:
            user = await get_current_user_optional(credentials)
        except HTTPException:
            user = None
        if user is not None:
            return f"user:{user.id}"
    return "anonymous"


async def idempotent_request(
    idempotency_key: Annotated[str | None, Header(alias=IDEMPOTENCY_HEADER)] = None,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security)] = None,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    db: AsyncSession = Depends(get_db, scope="function"),
) -> AsyncGenerator[IdempotentRequest | None, None]:
    """FastAPI dependency (declare with ``scope="function"``): the request's
    Idempotency-Key, or None without the header.

    Shares the route's session. When the route fails after reserving the key,
    the key is released here, after the route's uncommitted work is rolled
    back, so the client can send the request again.
    """
    if idempotency_key is None:
        yield None
        return
    request = IdempotentRequest(
        key=_valid_key(idempotency_key), scope=await _caller_scope(credentials, x_api_key), db=db
    )
    try:
        yield request
    finally:
        if request.row_id is not None and not request.completed:
            await _release(request)


IdempotencyKeyHeader = Depends(idempotent_request, scope="function")


def request_hash(endpoint: str, payload: BaseModel) -> str:
    """The request as the key remembers it: the endpoint and the fields the
    client sent, in a stable form, so key order and spacing do not matter."""
    canonical = json.dumps(
        {"endpoint": endpoint, "body": payload.model_dump(mode="json", exclude_unset=True)},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


async def begin(request: IdempotentRequest | None, endpoint: str, payload: BaseModel) -> JSONResponse | None:
    """Reserve the key, or answer for it.

    Call first thing in the route, before it reads or changes anything. Returns
    the stored response for a repeat, None when the route should go ahead (no
    key, or the key is now reserved for this request). Raises 422 for a key
    used with a different request and 409 while its first request is running.
    """
    if request is None:
        return None
    db = request.db
    digest = request_hash(endpoint, payload)
    now = _utcnow()
    # A request runs on a fresh session: committing here commits only the key.
    await db.commit()
    # Expired keys go first, this one included, so it can be used again.
    await db.execute(delete(IdempotencyKey).where(IdempotencyKey.created_at < now - RETENTION))
    row = IdempotencyKey(scope=request.scope, key=request.key, request_hash=digest, created_at=now)
    db.add(row)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
    else:
        request.row_id = row.id
        return None

    existing = await db.scalar(
        select(IdempotencyKey).where(IdempotencyKey.scope == request.scope, IdempotencyKey.key == request.key)
    )
    if existing is None:
        # The request holding it failed and released it in between.
        raise HTTPException(
            status_code=409,
            detail=f"A request with this {IDEMPOTENCY_HEADER} was just being processed; retry it",
            headers={"Retry-After": "1"},
        )
    if existing.request_hash != digest:
        raise HTTPException(
            status_code=422,
            detail=f"This {IDEMPOTENCY_HEADER} was already used for a different request",
        )
    if existing.response_body is None:
        if now - existing.created_at > _STALE_RESERVATION:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"The first request with this {IDEMPOTENCY_HEADER} did not finish. Check the queue "
                    "(for example by external_ref) before sending it again with a new key"
                ),
            )
        raise HTTPException(
            status_code=409,
            detail=f"A request with this {IDEMPOTENCY_HEADER} is still being processed; retry it shortly",
            headers={"Retry-After": "1"},
        )
    logger.info("Idempotency-Key replay for %s: answered with the stored response", request.scope)
    return JSONResponse(
        status_code=200,
        content=json.loads(existing.response_body),
        headers={REPLAYED_HEADER: "true"},
    )


async def complete(request: IdempotentRequest | None, response: Any, status_code: int = 200) -> None:
    """Store the route's response with its key, for repeats to answer with."""
    if request is None or request.row_id is None:
        return
    db = request.db
    await db.execute(
        update(IdempotencyKey)
        .where(IdempotencyKey.id == request.row_id)
        .values(response_status=status_code, response_body=json.dumps(jsonable_encoder(response)))
    )
    await db.commit()
    request.completed = True


async def _release(request: IdempotentRequest) -> None:
    """Free the key of a request that failed, so it can be sent again."""
    db = request.db
    try:
        # Whatever the failed route left uncommitted goes first; get_db would
        # roll it back anyway.
        await db.rollback()
        await db.execute(delete(IdempotencyKey).where(IdempotencyKey.id == request.row_id))
        await db.commit()
    except Exception:
        logger.exception("Could not release an Idempotency-Key after a failed request")
        try:
            await db.rollback()
        except Exception:
            pass
