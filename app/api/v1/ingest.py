import uuid
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Request, status

from app.api.deps import CurrentTenant, DBSession
from app.core.logging import get_correlation_id
from app.schemas.ingest import IngestEventRequest, IngestEventResponse
from app.services.ingest_service import ingest_webhook_event

router = APIRouter(prefix="/api/v1", tags=["ingest"])


def _normalize_idempotency_key(raw_key: str | None) -> str | None:
    """Trim and validate an optional Idempotency-Key header against DB limits."""
    if raw_key is None:
        return None
    cleaned = raw_key.strip()
    if not cleaned or len(cleaned) > 255:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Idempotency-Key header must be between 1 and 255 characters",
        )
    return cleaned


@router.post(
    "/ingest/{endpoint_id}",
    response_model=IngestEventResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def ingest_event(
    endpoint_id: uuid.UUID,
    payload_data: IngestEventRequest,
    request: Request,
    tenant: CurrentTenant,
    db: DBSession,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> IngestEventResponse:
    """Authenticate, deduplicate, and durably queue an incoming webhook event."""
    normalized_key = _normalize_idempotency_key(idempotency_key)
    correlation_id = (
        getattr(request.state, "correlation_id", None)
        or get_correlation_id()
        or str(uuid.uuid4())
    )

    return await ingest_webhook_event(
        db=db,
        tenant_id=tenant.id,
        endpoint_id=endpoint_id,
        payload_data=payload_data,
        correlation_id=correlation_id,
        idempotency_key=normalized_key,
    )