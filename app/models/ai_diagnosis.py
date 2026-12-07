import uuid
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin

if TYPE_CHECKING:
    from app.models.webhook_event import WebhookEvent


class FailureCategory(StrEnum):
    """Normalized root-cause classification for failed DLQ deliveries."""

    DESTINATION_UNAVAILABLE = "DESTINATION_UNAVAILABLE"
    AUTH_OR_SIGNATURE_ERROR = "AUTH_OR_SIGNATURE_ERROR"
    PAYLOAD_OR_SCHEMA_ERROR = "PAYLOAD_OR_SCHEMA_ERROR"
    ENDPOINT_MISCONFIGURATION = "ENDPOINT_MISCONFIGURATION"
    RATE_LIMITED_BY_DESTINATION = "RATE_LIMITED_BY_DESTINATION"
    UNKNOWN = "UNKNOWN"


class ReplaySafety(StrEnum):
    """Actionable replay recommendation for operators."""

    SAFE_TO_REPLAY = "SAFE_TO_REPLAY"
    FIX_PAYLOAD_FIRST = "FIX_PAYLOAD_FIRST"
    FIX_ENDPOINT_CONFIG = "FIX_ENDPOINT_CONFIG"
    DO_NOT_REPLAY = "DO_NOT_REPLAY"


class AIDiagnosis(Base, TimestampMixin):
    """Cached structured AI root-cause diagnosis for a failed DLQ webhook event."""

    __tablename__ = "ai_diagnoses"
    __table_args__ = (
        CheckConstraint(
            "failure_category IN ("
            "'DESTINATION_UNAVAILABLE', "
            "'AUTH_OR_SIGNATURE_ERROR', "
            "'PAYLOAD_OR_SCHEMA_ERROR', "
            "'ENDPOINT_MISCONFIGURATION', "
            "'RATE_LIMITED_BY_DESTINATION', "
            "'UNKNOWN'"
            ")",
            name="valid_failure_category",
        ),
        CheckConstraint(
            "replay_safety IN ("
            "'SAFE_TO_REPLAY', "
            "'FIX_PAYLOAD_FIRST', "
            "'FIX_ENDPOINT_CONFIG', "
            "'DO_NOT_REPLAY'"
            ")",
            name="valid_replay_safety",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("webhook_events.id", ondelete="RESTRICT"),
        unique=True,
        nullable=False,
    )
    failure_category: Mapped[str] = mapped_column(String(64), nullable=False)
    replay_safety: Mapped[str] = mapped_column(String(32), nullable=False)
    root_cause: Mapped[str] = mapped_column(Text, nullable=False)
    suggested_fix: Mapped[str] = mapped_column(Text, nullable=False)
    model_name: Mapped[str] = mapped_column(String(64), nullable=False)

    event: Mapped["WebhookEvent"] = relationship(lazy="raise")