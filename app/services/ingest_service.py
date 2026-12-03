import logging
import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Endpoint, EventStatus, WebhookEvent
from app.schemas.ingest import IngestEventRequest, IngestEventResponse

logger = logging.getLogger(__name__)


async def ingest_webhook_event(
    *,
    db: AsyncSession,
    tenant_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    payload_data: IngestEventRequest,
    correlation_id: str,
    idempotency_key: str | None,
) -> IngestEventResponse:
    """Persist an incoming webhook durably with atomic idempotency deduplication."""
    endpoint = (
        await db.execute(
            select(Endpoint).where(
                Endpoint.id == endpoint_id,
                Endpoint.tenant_id == tenant_id,
            )
        )
    ).scalar_one_or_none()

    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Endpoint not found",
        )

    if not endpoint.is_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Endpoint is paused and cannot accept new events",
        )

    insert_stmt = (
        pg_insert(WebhookEvent)
        .values(
            id=uuid.uuid4(),
            endpoint_id=endpoint.id,
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
            ordering_key=payload_data.ordering_key,
            event_type=payload_data.event_type,
            payload=payload_data.payload,
            headers=payload_data.headers,
            status=EventStatus.PENDING.value,
        )
        .on_conflict_do_nothing(
            index_elements=["endpoint_id", "idempotency_key"]
        )
        .returning(
            WebhookEvent.id,
            WebhookEvent.endpoint_id,
            WebhookEvent.correlation_id,
            WebhookEvent.status,
            WebhookEvent.created_at,
        )
    )

    inserted_row = (await db.execute(insert_stmt)).one_or_none()
    if inserted_row is not None:
        await db.commit()
        logger.info(
            "Ingested webhook event %s for endpoint %s",
            inserted_row.id,
            inserted_row.endpoint_id,
        )
        return IngestEventResponse(
            event_id=inserted_row.id,
            endpoint_id=inserted_row.endpoint_id,
            correlation_id=inserted_row.correlation_id,
            status=EventStatus(inserted_row.status),
            deduplicated=False,
            created_at=inserted_row.created_at,
        )

    existing = (
        await db.execute(
            select(WebhookEvent).where(
                WebhookEvent.endpoint_id == endpoint.id,
                WebhookEvent.idempotency_key == idempotency_key,
            )
        )
    ).scalar_one()
    await db.commit()

    logger.info(
        "Deduplicated webhook event %s for endpoint %s",
        existing.id,
        existing.endpoint_id,
    )
    return IngestEventResponse(
        event_id=existing.id,
        endpoint_id=existing.endpoint_id,
        correlation_id=existing.correlation_id,
        status=EventStatus(existing.status),
        deduplicated=True,
        created_at=existing.created_at,
    )