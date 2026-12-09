import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import (
    AIDiagnosis,
    Endpoint,
    EventStatus,
    FailureCategory,
    ReplaySafety,
    WebhookEvent,
)
from app.schemas.ai_triage import AIDiagnosisResponse
from app.schemas.dlq import DeliveryAttemptResponse, DLQEventSummary
from app.schemas.events import (
    EventDetailResponse,
    EventListResponse,
    TenantMetricsResponse,
)


async def list_tenant_events(
    *,
    db: AsyncSession,
    tenant_id: uuid.UUID,
    status_filter: EventStatus | None = None,
    endpoint_id: uuid.UUID | None = None,
    limit: int = 20,
    offset: int = 0,
) -> EventListResponse:
    """List webhook events scoped to a tenant with optional status and endpoint filters."""
    if limit < 1 or limit > 100:
        raise ValueError("limit must be between 1 and 100")
    if offset < 0:
        raise ValueError("offset must be non-negative")

    filters = [Endpoint.tenant_id == tenant_id]
    if status_filter is not None:
        filters.append(WebhookEvent.status == status_filter.value)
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

    return EventListResponse(
        items=[DLQEventSummary.model_validate(ev) for ev in events],
        total=total,
        limit=limit,
        offset=offset,
    )


async def get_tenant_event_detail(
    *,
    db: AsyncSession,
    tenant_id: uuid.UUID,
    event_id: uuid.UUID,
) -> EventDetailResponse:
    """Return full event payload, delivery attempts, and optional cached AI diagnosis."""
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

    cached_diag = (
        await db.execute(select(AIDiagnosis).where(AIDiagnosis.event_id == event.id))
    ).scalar_one_or_none()

    diagnosis_response: AIDiagnosisResponse | None = None
    if cached_diag is not None:
        diagnosis_response = AIDiagnosisResponse(
            event_id=cached_diag.event_id,
            failure_category=FailureCategory(cached_diag.failure_category),
            replay_safety=ReplaySafety(cached_diag.replay_safety),
            root_cause=cached_diag.root_cause,
            suggested_fix=cached_diag.suggested_fix,
            model_name=cached_diag.model_name,
            cached=True,
            degraded=False,
            diagnosed_at=cached_diag.updated_at,
        )

    ordered_attempts = sorted(event.attempts, key=lambda attempt: attempt.attempt_number)
    return EventDetailResponse(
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
        attempts=[DeliveryAttemptResponse.model_validate(item) for item in ordered_attempts],
        ai_diagnosis=diagnosis_response,
    )


async def get_tenant_metrics(
    *,
    db: AsyncSession,
    tenant_id: uuid.UUID,
) -> TenantMetricsResponse:
    """Compute endpoint and event status aggregates for the authenticated tenant."""
    ep_row = (
        await db.execute(
            select(
                func.count(Endpoint.id),
                func.count(Endpoint.id).filter(Endpoint.is_active.is_(True)),
            ).where(Endpoint.tenant_id == tenant_id)
        )
    ).one()

    status_rows = (
        await db.execute(
            select(WebhookEvent.status, func.count(WebhookEvent.id))
            .join(Endpoint, WebhookEvent.endpoint_id == Endpoint.id)
            .where(Endpoint.tenant_id == tenant_id)
            .group_by(WebhookEvent.status)
        )
    ).all()

    counts: dict[str, int] = {status_val: int(cnt) for status_val, cnt in status_rows}
    total_events = sum(counts.values())

    return TenantMetricsResponse(
        total_endpoints=int(ep_row[0]),
        active_endpoints=int(ep_row[1]),
        total_events=total_events,
        pending_events=counts.get(EventStatus.PENDING.value, 0),
        processing_events=counts.get(EventStatus.PROCESSING.value, 0),
        retrying_events=counts.get(EventStatus.RETRYING.value, 0),
        delivered_events=counts.get(EventStatus.DELIVERED.value, 0),
        failed_events=counts.get(EventStatus.FAILED.value, 0),
    )