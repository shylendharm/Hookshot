import json
import uuid

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy import select

from app.api.deps import DBSession
from app.core.logging import get_correlation_id
from app.core.providers import PROVIDER_ADAPTERS, ProviderName
from app.core.security import decrypt_secret
from app.models import Endpoint, Tenant
from app.schemas.ingest import MAX_PAYLOAD_BYTES, IngestEventRequest, IngestEventResponse
from app.services.ingest_service import ingest_webhook_event

router = APIRouter(prefix="/api/v1", tags=["providers"])


@router.post(
    "/ingest/{provider}/{endpoint_id}",
    response_model=IngestEventResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def ingest_provider_webhook(
    provider: ProviderName,
    endpoint_id: uuid.UUID,
    request: Request,
    db: DBSession,
) -> IngestEventResponse:
    """Verify an external provider HMAC signature over raw bytes and queue the event."""
    adapter = PROVIDER_ADAPTERS[provider]
    raw_body = await request.body()

    if len(raw_body) > MAX_PAYLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"payload exceeds maximum size of {MAX_PAYLOAD_BYTES} bytes",
        )

    row = (
        await db.execute(
            select(Endpoint, Tenant)
            .join(Tenant, Endpoint.tenant_id == Tenant.id)
            .where(Endpoint.id == endpoint_id)
        )
    ).one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Endpoint not found",
        )

    endpoint, tenant = row
    sig_header = request.headers.get(adapter.signature_header)
    secret = decrypt_secret(endpoint.signing_secret_encrypted)

    if not adapter.verify_signature(
        secret=secret,
        raw_body=raw_body,
        signature_header=sig_header,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or missing {adapter.signature_header} signature",
        )

    if not tenant.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tenant account is inactive",
        )

    try:
        parsed_body = json.loads(raw_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Webhook body must be valid UTF-8 JSON",
        ) from exc

    if not isinstance(parsed_body, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Webhook JSON body must be an object",
        )

    try:
        normalized = adapter.extract_metadata(request.headers, parsed_body)
        if normalized.idempotency_key is not None and len(normalized.idempotency_key) > 255:
            raise ValueError("Provider idempotency header must not exceed 255 characters")
        payload_data = IngestEventRequest(
            event_type=normalized.event_type,
            payload=parsed_body,
            headers=normalized.headers,
        )
    except (ValueError, ValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    correlation_id = (
        getattr(request.state, "correlation_id", None)
        or get_correlation_id()
        or str(uuid.uuid4())
    )

    return await ingest_webhook_event(
        db=db,
        tenant_id=tenant.id,
        endpoint_id=endpoint.id,
        payload_data=payload_data,
        correlation_id=correlation_id,
        idempotency_key=normalized.idempotency_key,
    )