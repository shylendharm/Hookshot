import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import CurrentTenant, DBSession
from app.models import EventStatus
from app.schemas.events import (
    EventDetailResponse,
    EventListResponse,
    TenantMetricsResponse,
)
from app.services.event_service import (
    get_tenant_event_detail,
    get_tenant_metrics,
    list_tenant_events,
)

router = APIRouter(prefix="/api/v1", tags=["events"])


@router.get("/metrics", response_model=TenantMetricsResponse)
async def get_metrics(
    tenant: CurrentTenant,
    db: DBSession,
) -> TenantMetricsResponse:
    """Return aggregated endpoint and event delivery counts for the current tenant."""
    return await get_tenant_metrics(db=db, tenant_id=tenant.id)

@router.get("/events", response_model=EventListResponse)
async def list_events(
    tenant: CurrentTenant,
    db: DBSession,
    status_filter: Annotated[EventStatus | None, Query(alias="status")] = None,
    endpoint_id: Annotated[uuid.UUID | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EventListResponse:
    """List webhook events owned by the authenticated tenant."""
    return await list_tenant_events(
        db=db,
        tenant_id=tenant.id,
        status_filter=status_filter,
        endpoint_id=endpoint_id,
        limit=limit,
        offset=offset,
    )

@router.get("/events/{event_id}", response_model=EventDetailResponse)
async def get_event_detail(
    event_id: uuid.UUID,
    tenant: CurrentTenant,
    db: DBSession,
) -> EventDetailResponse:
    """Inspect a single webhook event, its attempt history, and any cached AI diagnosis."""
    return await get_tenant_event_detail(
        db=db,
        tenant_id=tenant.id,
        event_id=event_id,
    )