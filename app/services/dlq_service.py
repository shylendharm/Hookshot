import logging
import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Endpoint, EventStatus, WebhookEvent
from app.schemas.dlq import (
    DLQEventDetailResponse,
    DLQListResponse,
    DLQReplayResponse,
)
from app.services.event_service import get_tenant_event_detail, list_tenant_events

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
    events_page = await list_tenant_events(
        db=db,
        tenant_id=tenant_id,
        status_filter=EventStatus.FAILED,
        endpoint_id=endpoint_id,
        limit=limit,
        offset=offset,
    )
    return DLQListResponse(
        items=events_page.items,
        total=events_page.total,
        limit=events_page.limit,
        offset=events_page.offset,
    )


async def get_dlq_event_detail(
    *,
    db: AsyncSession,
    tenant_id: uuid.UUID,
    event_id: uuid.UUID,
) -> DLQEventDetailResponse:
    """Return full event payload, metadata, and chronological attempt history."""
    detail = await get_tenant_event_detail(
        db=db,
        tenant_id=tenant_id,
        event_id=event_id,
    )
    return DLQEventDetailResponse(**detail.model_dump(exclude={"ai_diagnosis"}))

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