import logging
from datetime import timedelta

from sqlalchemy import case, exists, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased, selectinload

from app.models import Endpoint, EventStatus, WebhookEvent

logger = logging.getLogger(__name__)

_READY_STATUSES = (EventStatus.PENDING.value, EventStatus.RETRYING.value)
_INFLIGHT_STATUSES = (
    EventStatus.PENDING.value,
    EventStatus.PROCESSING.value,
    EventStatus.RETRYING.value,
)


async def claim_ready_events(
    db: AsyncSession,
    *,
    batch_size: int = 10,
) -> list[WebhookEvent]:
    """Atomically claim up to batch_size due events respecting per-key FIFO."""
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")

    prev_event = aliased(WebhookEvent)
    has_active_predecessor = exists(
        select(1).where(
            prev_event.ordering_key.is_not(None),
            prev_event.endpoint_id == WebhookEvent.endpoint_id,
            prev_event.ordering_key == WebhookEvent.ordering_key,
            prev_event.sequence_id < WebhookEvent.sequence_id,
            prev_event.status.in_(_INFLIGHT_STATUSES),
        )
    )

    endpoint_is_active = exists(
        select(1).where(
            Endpoint.id == WebhookEvent.endpoint_id,
            Endpoint.is_active.is_(True),
        )
    )

    candidate_cte = (
        select(WebhookEvent.id)
        .where(
            WebhookEvent.status.in_(_READY_STATUSES),
            WebhookEvent.next_retry_at <= func.statement_timestamp(),
            endpoint_is_active,
            or_(
                WebhookEvent.ordering_key.is_(None),
                ~has_active_predecessor,
            ),
        )
        .order_by(WebhookEvent.next_retry_at.asc(), WebhookEvent.sequence_id.asc())
        .limit(batch_size)
        .with_for_update(of=WebhookEvent, skip_locked=True)
        .cte("candidate_events")
    )

    update_stmt = (
        update(WebhookEvent)
        .where(WebhookEvent.id == candidate_cte.c.id)
        .values(
            status=EventStatus.PROCESSING.value,
            locked_at=func.now(),
        )
        .returning(WebhookEvent.id)
    )

    claimed_ids = list((await db.execute(update_stmt)).scalars().all())
    if not claimed_ids:
        await db.commit()
        return []

    events_result = await db.execute(
        select(WebhookEvent)
        .options(selectinload(WebhookEvent.endpoint))
        .where(WebhookEvent.id.in_(claimed_ids))
        .order_by(WebhookEvent.next_retry_at.asc(), WebhookEvent.sequence_id.asc())
    )
    events = list(events_result.scalars().all())
    await db.commit()
    return events


async def reclaim_stale_processing_events(
    db: AsyncSession,
    *,
    lease_seconds: int = 60,
) -> int:
    """Return events stuck in PROCESSING beyond lease_seconds back to RETRYING or FAILED."""
    if lease_seconds <= 0:
        raise ValueError("lease_seconds must be positive")

    cutoff = func.statement_timestamp() - timedelta(seconds=lease_seconds)
    reclaim_stmt = (
        update(WebhookEvent)
        .where(
            WebhookEvent.status == EventStatus.PROCESSING.value,
            WebhookEvent.locked_at.is_not(None),
            WebhookEvent.locked_at < cutoff,
        )
        .values(
            status=case(
                (
                    WebhookEvent.attempt_count >= WebhookEvent.max_attempts,
                    EventStatus.FAILED.value,
                ),
                else_=EventStatus.RETRYING.value,
            ),
            next_retry_at=func.statement_timestamp(),
            locked_at=None,
        )
        .returning(WebhookEvent.id)
    )

    reclaimed_ids = list((await db.execute(reclaim_stmt)).scalars().all())
    await db.commit()
    if reclaimed_ids:
        logger.warning("Reclaimed %d stale PROCESSING events", len(reclaimed_ids))
    return len(reclaimed_ids)

