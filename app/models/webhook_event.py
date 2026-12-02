import uuid
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin

if TYPE_CHECKING:
    from app.models.delivery_attempt import DeliveryAttempt
    from app.models.endpoint import Endpoint


class EventStatus(StrEnum):
    """Legal lifecycle states for a webhook event."""

    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    DELIVERED = "DELIVERED"
    RETRYING = "RETRYING"
    FAILED = "FAILED"


class WebhookEvent(Base, TimestampMixin):
    """Durably persisted webhook event and PostgreSQL-backed queue item."""

    __tablename__ = "webhook_events"
    __table_args__ = (
        UniqueConstraint("endpoint_id", "idempotency_key"),
        CheckConstraint(
            "status IN ('PENDING', 'PROCESSING', 'DELIVERED', 'RETRYING', 'FAILED')",
            name="valid_status",
        ),
        CheckConstraint("attempt_count >= 0", name="non_negative_attempt_count"),
        CheckConstraint("max_attempts > 0", name="positive_max_attempts"),
        Index(
            "ix_webhook_events_ready_queue",
            "next_retry_at",
            "sequence_id",
            postgresql_where=text("status IN ('PENDING', 'RETRYING')"),
        ),
        Index(
            "ix_webhook_events_fifo_inflight",
            "endpoint_id",
            "ordering_key",
            "sequence_id",
            postgresql_where=text(
                "ordering_key IS NOT NULL AND status IN ('PENDING', 'PROCESSING', 'RETRYING')"
            ),
        ),
        Index(
            "ix_webhook_events_endpoint_status_created",
            "endpoint_id",
            "status",
            "created_at",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    sequence_id: Mapped[int] = mapped_column(
        BigInteger,
        Identity(),
        nullable=False,
    )
    endpoint_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("endpoints.id", ondelete="RESTRICT"),
        nullable=False,
    )
    idempotency_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    ordering_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    headers: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        default=dict,
        server_default=text("'{}'::jsonb"),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(20),
        default=EventStatus.PENDING.value,
        server_default=text("'PENDING'"),
        nullable=False,
    )
    attempt_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default=text("0"),
        nullable=False,
    )
    max_attempts: Mapped[int] = mapped_column(
        Integer,
        default=5,
        server_default=text("5"),
        nullable=False,
    )
    next_retry_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    locked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    endpoint: Mapped["Endpoint"] = relationship(
        back_populates="events",
        lazy="raise",
    )
    attempts: Mapped[list["DeliveryAttempt"]] = relationship(
        back_populates="event",
        lazy="raise",
        passive_deletes=True,
    )