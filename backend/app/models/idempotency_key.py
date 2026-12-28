from datetime import datetime

from sqlalchemy import DateTime, Index, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.core.database import Base


class IdempotencyKey(Base):
    """A queue-creating request sent with an ``Idempotency-Key`` header (#4143).

    One row per key and caller. A repeat of the request within the retention
    window answers with the stored response instead of queueing the print a
    second time. The unique index is what keeps two concurrent requests with
    the same key from both creating: the second insert fails and that request
    answers from the first one's row.
    """

    __tablename__ = "idempotency_keys"
    __table_args__ = (Index("uq_idempotency_keys_scope_key", "scope", "key", unique=True),)

    id: Mapped[int] = mapped_column(primary_key=True)
    # Who sent it: "api_key:<id>", "user:<id>", or "anonymous" with auth off.
    # Text rather than a foreign key: API key and user ids are never reused.
    scope: Mapped[str] = mapped_column(String(64))
    key: Mapped[str] = mapped_column(String(255))
    # SHA-256 of the endpoint and the request body, to refuse the same key
    # sent with a different request.
    request_hash: Mapped[str] = mapped_column(String(64))
    # None while the first request is still running.
    response_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), index=True)
