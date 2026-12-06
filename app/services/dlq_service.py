import logging
import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import Endpoint, EventStatus, WebhookEvent
from app.schemas.dlq import (
    DeliveryAttemptResponse,
    DLQEventDetailResponse,
    DLQEventSummary,
    DLQListResponse,
    DLQReplayResponse,
)

logger = logging.getLogger(__name__)

REPLAY_EXTRA_ATTEMPTS = 5


async def list_dlq_events(
    *,
    db: AsyncSession,
    tenant_id: uuid.UUID,
    endpoint_id: uuid.UUID | None = None,
    limit: int = 20,
    offset: int = 0,
) -> DLQListResponse:
    """List FAILED DLQ events scoped to the authenticated tenant, newest first."""
    if limit < 1 or limit > 100:
        raise ValueError("limit must be between 1 and 100")
    if offset < 0:
        raise ValueError("offset must be non-negative")

    filters = [
        Endpoint.tenant_id == tenant_id,
        WebhookEvent.status == EventStatus.FAILED.value,
    ]
    if endpoint_id is not None:
        filters.append(WebhookEvent.endpoint_id == endpoint_id)

    total = (
        await db.execute(
            select(func.count())
            .select_from(WebhookEvent)
            .join(Endpoint, WebhookEvent.endpoint_id == Endpoint.id)
            .where(*filters)
        )
    ).scalar_one()

    events = (
        await db.execute(
            select(WebhookEvent)
            .join(Endpoint, WebhookEvent.endpoint_id == Endpoint.id)
            .where(*filters)
            .order_by(WebhookEvent.created_at.desc(), WebhookEvent.sequence_id.desc())
            .limit(limit)
            .offset(offset)
        )
    ).scalars().all()

    return DLQListResponse(
        items=[DLQEventSummary.model_validate(ev) for ev in events],
        total=total,
        limit=limit,
        offset=offset,
    )


async def get_dlq_event_detail(
    *,
    db: AsyncSession,
    tenant_id: uuid.UUID,
    event_id: uuid.UUID,
) -> DLQEventDetailResponse:
    """Return full event payload, metadata, and chronological attempt history."""
    event = (
        await db.execute(
            select(WebhookEvent)
            .join(Endpoint, WebhookEvent.endpoint_id == Endpoint.id)
            .options(selectinload(WebhookEvent.attempts))
            .where(
                WebhookEvent.id == event_id,
                Endpoint.tenant_id == tenant_id,
            )
        )
    ).scalar_one_or_none()

    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Event not found",
        )

    ordered_attempts = sorted(event.attempts, key=lambda a: a.attempt_number)
    return DLQEventDetailResponse(
        id=event.id,
        endpoint_id=event.endpoint_id,
        correlation_id=event.correlation_id,
        ordering_key=event.ordering_key,
        event_type=event.event_type,
        status=EventStatus(event.status),
        attempt_count=event.attempt_count,
        max_attempts=event.max_attempts,
        created_at=event.created_at,
        updated_at=event.updated_at,
        payload=event.payload,
        headers=event.headers,
        attempts=[DeliveryAttemptResponse.model_validate(a) for a in ordered_attempts],
    )


async def replay_dlq_event(
    *,
    db: AsyncSession,
    tenant_id: uuid.UUID,
    event_id: uuid.UUID,
) -> DLQReplayResponse:
    """Atomically transition a FAILED DLQ event back to PENDING with fresh attempts."""
    row = (
        await db.execute(
            select(WebhookEvent, Endpoint)
            .join(Endpoint, WebhookEvent.endpoint_id == Endpoint.id)
            .where(
                WebhookEvent.id == event_id,
                Endpoint.tenant_id == tenant_id,
            )
        )
    ).one_or_none()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Event not found",
        )

    event, endpoint = row
    if not endpoint.is_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot replay event for a paused endpoint",
        )

    if event.status != EventStatus.FAILED.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Only FAILED events can be replayed (current status: {event.status})",
        )

    replayed_row = (
        await db.execute(
            update(WebhookEvent)
            .where(
                WebhookEvent.id == event.id,
                WebhookEvent.status == EventStatus.FAILED.value,
            )
            .values(
                status=EventStatus.PENDING.value,
                max_attempts=WebhookEvent.attempt_count + REPLAY_EXTRA_ATTEMPTS,
                next_retry_at=func.statement_timestamp(),
                locked_at=None,
            )
            .returning(
                WebhookEvent.id,
                WebhookEvent.endpoint_id,
                WebhookEvent.status,
                WebhookEvent.attempt_count,
                WebhookEvent.next_retry_at,
            )
        )
    ).one_or_none()

    if replayed_row is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Event was already replayed concurrently",
        )

    await db.commit()
    logger.info("Replayed DLQ event %s for endpoint %s", replayed_row.id, replayed_row.endpoint_id)

    return DLQReplayResponse(
        event_id=replayed_row.id,
        endpoint_id=replayed_row.endpoint_id,
        status=EventStatus(replayed_row.status),
        attempt_count=replayed_row.attempt_count,
        next_retry_at=replayed_row.next_retry_at,
    )