import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.models import EventStatus


class DeliveryAttemptResponse(BaseModel):
    """Single historical delivery attempt diagnostic record."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    attempt_number: int
    http_status_code: int | None
    latency_ms: int
    response_body: str | None
    error_message: str | None
    worker_id: str
    attempted_at: datetime


class DLQEventSummary(BaseModel):
    """Lightweight summary of a permanently failed DLQ webhook event."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID
    correlation_id: str
    ordering_key: str | None
    event_type: str
    status: EventStatus
    attempt_count: int
    max_attempts: int
    created_at: datetime
    updated_at: datetime


class DLQListResponse(BaseModel):
    """Paginated list of DLQ events belonging to the authenticated tenant."""

    items: list[DLQEventSummary]
    total: int
    limit: int
    offset: int


class DLQEventDetailResponse(DLQEventSummary):
    """Full DLQ diagnostic view including payload, headers, and attempt history."""

    payload: dict[str, Any]
    headers: dict[str, Any]
    attempts: list[DeliveryAttemptResponse]


class DLQReplayResponse(BaseModel):
    """Confirmation returned when a FAILED DLQ event is requeued as PENDING."""

    event_id: uuid.UUID
    endpoint_id: uuid.UUID
    status: EventStatus
    attempt_count: int
    next_retry_at: datetime