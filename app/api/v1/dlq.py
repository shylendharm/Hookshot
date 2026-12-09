import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import CurrentTenant, DBSession, RedisClient, enforce_api_rate_limit
from app.schemas.ai_triage import AIDiagnosisResponse
from app.schemas.dlq import (
    DLQEventDetailResponse,
    DLQListResponse,
    DLQReplayResponse,
)
from app.services.ai_triage_service import diagnose_dlq_event
from app.services.dlq_service import (
    get_dlq_event_detail,
    list_dlq_events,
    replay_dlq_event,
)

router = APIRouter(prefix="/api/v1/dlq", tags=["dlq"])
_AI_DIAGNOSE_LIMIT_PER_MIN = 20


@router.get("", response_model=DLQListResponse)
async def list_dlq(
    tenant: CurrentTenant,
    db: DBSession,
    endpoint_id: Annotated[uuid.UUID | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DLQListResponse:
    """List FAILED DLQ events for the authenticated tenant."""
    return await list_dlq_events(
        db=db,
        tenant_id=tenant.id,
        endpoint_id=endpoint_id,
        limit=limit,
        offset=offset,
    )


@router.get("/{event_id}", response_model=DLQEventDetailResponse)
async def get_dlq_event(
    event_id: uuid.UUID,
    tenant: CurrentTenant,
    db: DBSession,
) -> DLQEventDetailResponse:
    """Fetch full event payload and chronological delivery attempts."""
    return await get_dlq_event_detail(
        db=db,
        tenant_id=tenant.id,
        event_id=event_id,
    )


@router.post("/{event_id}/replay", response_model=DLQReplayResponse)
async def replay_event(
    event_id: uuid.UUID,
    tenant: CurrentTenant,
    db: DBSession,
) -> DLQReplayResponse:
    """Requeue a FAILED DLQ event back to PENDING for immediate delivery."""
    return await replay_dlq_event(
        db=db,
        tenant_id=tenant.id,
        event_id=event_id,
    )

@router.post("/{event_id}/diagnose", response_model=AIDiagnosisResponse)
async def diagnose_event(
    event_id: uuid.UUID,
    tenant: CurrentTenant,
    db: DBSession,
    redis: RedisClient,
    refresh: Annotated[bool, Query()] = False,
) -> AIDiagnosisResponse:
    """Run PII-redacted AI root-cause diagnosis for a FAILED DLQ event."""
    await enforce_api_rate_limit(
        redis=redis,
        scope_key=f"ratelimit:api:diagnose:{tenant.id}",
        prod_limit=_AI_DIAGNOSE_LIMIT_PER_MIN,
        window_ms=60_000,
    )
    return await diagnose_dlq_event(
        db=db,
        tenant_id=tenant.id,
        event_id=event_id,
        refresh=refresh,
    )