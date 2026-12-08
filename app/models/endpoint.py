import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Integer, Text, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin

if TYPE_CHECKING:
    from app.models.tenant import Tenant
    from app.models.webhook_event import WebhookEvent


class Endpoint(Base, TimestampMixin):
    """Registered webhook destination URL and delivery policy for a tenant."""

    __tablename__ = "endpoints"
    __table_args__ = (
        CheckConstraint("rate_limit_per_sec > 0", name="positive_rate_limit"),
        CheckConstraint(
            "timeout_ms >= 100 AND timeout_ms <= 30000",
            name="valid_timeout_ms",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    url: Mapped[str] = mapped_column(Text, nullable=False)
    signing_secret_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    previous_signing_secret_encrypted: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
    secret_grace_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    subscribed_events: Mapped[list[str]] = mapped_column(
        JSONB,
        default=list,
        server_default=text("'[]'::jsonb"),
        nullable=False,
    )
    rate_limit_per_sec: Mapped[int] = mapped_column(
        Integer,
        default=50,
        server_default=text("50"),
        nullable=False,
    )
    timeout_ms: Mapped[int] = mapped_column(
        Integer,
        default=5000,
        server_default=text("5000"),
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=text("true"),
        nullable=False,
    )

    tenant: Mapped["Tenant"] = relationship(
        back_populates="endpoints",
        lazy="raise",
    )
    events: Mapped[list["WebhookEvent"]] = relationship(
        back_populates="endpoint",
        lazy="raise",
        passive_deletes=True,
    )