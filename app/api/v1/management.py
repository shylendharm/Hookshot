import logging
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, status
from redis.exceptions import RedisError
from sqlalchemy import select

from app.api.deps import (
    CurrentTenant,
    DBSession,
    RedisClient,
    enforce_api_rate_limit,
    extract_client_ip,
)
from app.core.security import (
    encrypt_secret,
    generate_api_key,
    generate_signing_secret,
)
from app.models import Endpoint, Tenant
from app.schemas.management import (
    CircuitStatusResponse,
    EndpointCreateRequest,
    EndpointCreateResponse,
    EndpointResponse,
    EndpointUpdateRequest,
    SecretRotateRequest,
    SecretRotateResponse,
    TenantCreateRequest,
    TenantCreateResponse,
    TenantResponse,
)
from app.services.circuit_breaker import (
    CircuitState,
    get_circuit_status,
    record_circuit_success,
)

router = APIRouter(prefix="/api/v1", tags=["management"])
logger = logging.getLogger(__name__)
_TENANT_CREATE_LIMIT_PER_MIN = 15

async def _get_owned_endpoint(
    db: DBSession,
    endpoint_id: uuid.UUID,
    tenant_id: uuid.UUID,
) -> Endpoint:
    """Fetch an endpoint scoped strictly to the owning tenant or raise 404."""
    result = await db.execute(
        select(Endpoint).where(
            Endpoint.id == endpoint_id,
            Endpoint.tenant_id == tenant_id,
        )
    )
    endpoint = result.scalar_one_or_none()
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Endpoint not found",
        )
    return endpoint


@router.post(
    "/tenants",
    response_model=TenantCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_tenant(
    payload: TenantCreateRequest,
    request: Request,
    db: DBSession,
    redis: RedisClient,
) -> TenantCreateResponse:
    """Provision a new tenant and return its raw API key once."""
    client_ip = extract_client_ip(request)
    await enforce_api_rate_limit(
        redis=redis,
        scope_key=f"ratelimit:api:tenants:{client_ip}",
        prod_limit=_TENANT_CREATE_LIMIT_PER_MIN,
        window_ms=60_000,
    )
    raw_key, key_prefix, key_hash = generate_api_key()
    tenant = Tenant(
        name=payload.name,
        api_key_hash=key_hash,
        api_key_prefix=key_prefix,
    )
    db.add(tenant)
    await db.commit()
    await db.refresh(tenant)

    return TenantCreateResponse(
        id=tenant.id,
        name=tenant.name,
        api_key_prefix=tenant.api_key_prefix,
        is_active=tenant.is_active,
        created_at=tenant.created_at,
        api_key=raw_key,
    )


@router.get("/tenants/me", response_model=TenantResponse)
async def get_my_tenant(tenant: CurrentTenant) -> TenantResponse:
    """Return metadata for the currently authenticated tenant."""
    return TenantResponse.model_validate(tenant)


@router.post(
    "/endpoints",
    response_model=EndpointCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_endpoint(
    payload: EndpointCreateRequest,
    tenant: CurrentTenant,
    db: DBSession,
) -> EndpointCreateResponse:
    """Register a new destination webhook URL with an encrypted signing secret."""
    raw_secret = generate_signing_secret()
    encrypted_secret = encrypt_secret(raw_secret)

    endpoint = Endpoint(
        tenant_id=tenant.id,
        url=payload.url,
        signing_secret_encrypted=encrypted_secret,
        subscribed_events=payload.subscribed_events,
        rate_limit_per_sec=payload.rate_limit_per_sec,
        timeout_ms=payload.timeout_ms,
    )
    db.add(endpoint)
    await db.commit()
    await db.refresh(endpoint)

    return EndpointCreateResponse(
        id=endpoint.id,
        tenant_id=endpoint.tenant_id,
        url=endpoint.url,
        rate_limit_per_sec=endpoint.rate_limit_per_sec,
        timeout_ms=endpoint.timeout_ms,
        is_active=endpoint.is_active,
        subscribed_events=endpoint.subscribed_events,
        secret_grace_until=endpoint.secret_grace_until,
        created_at=endpoint.created_at,
        updated_at=endpoint.updated_at,
        signing_secret=raw_secret,
    )


@router.get("/endpoints", response_model=list[EndpointResponse])
async def list_endpoints(
    tenant: CurrentTenant,
    db: DBSession,
) -> list[EndpointResponse]:
    """List all endpoints owned by the authenticated tenant."""
    result = await db.execute(
        select(Endpoint)
        .where(Endpoint.tenant_id == tenant.id)
        .order_by(Endpoint.created_at.desc())
    )
    endpoints = result.scalars().all()
    return [EndpointResponse.model_validate(ep) for ep in endpoints]


@router.get("/endpoints/{endpoint_id}", response_model=EndpointResponse)
async def get_endpoint(
    endpoint_id: uuid.UUID,
    tenant: CurrentTenant,
    db: DBSession,
) -> EndpointResponse:
    """Fetch a single endpoint owned by the authenticated tenant."""
    endpoint = await _get_owned_endpoint(db, endpoint_id, tenant.id)
    return EndpointResponse.model_validate(endpoint)


@router.patch("/endpoints/{endpoint_id}", response_model=EndpointResponse)
async def update_endpoint(
    endpoint_id: uuid.UUID,
    payload: EndpointUpdateRequest,
    tenant: CurrentTenant,
    db: DBSession,
) -> EndpointResponse:
    """Update URL, rate limit, timeout, or active status for an owned endpoint."""
    endpoint = await _get_owned_endpoint(db, endpoint_id, tenant.id)

    updates = payload.model_dump(exclude_unset=True)
    for field_name, field_value in updates.items():
        setattr(endpoint, field_name, field_value)

    await db.commit()
    await db.refresh(endpoint)
    return EndpointResponse.model_validate(endpoint)

@router.post("/endpoints/{endpoint_id}/rotate-secret", response_model=SecretRotateResponse)
async def rotate_endpoint_secret(
    endpoint_id: uuid.UUID,
    tenant: CurrentTenant,
    db: DBSession,
    payload: SecretRotateRequest | None = None,
) -> SecretRotateResponse:
    """Rotate an endpoint signing secret with an optional zero-downtime grace window."""
    endpoint = await _get_owned_endpoint(db, endpoint_id, tenant.id)
    config = payload or SecretRotateRequest()
    new_secret = generate_signing_secret()
    new_encrypted = encrypt_secret(new_secret)

    if config.grace_period_seconds > 0:
        endpoint.previous_signing_secret_encrypted = endpoint.signing_secret_encrypted
        endpoint.secret_grace_until = datetime.now(UTC) + timedelta(
            seconds=config.grace_period_seconds
        )
    else:
        endpoint.previous_signing_secret_encrypted = None
        endpoint.secret_grace_until = None

    endpoint.signing_secret_encrypted = new_encrypted
    await db.commit()
    await db.refresh(endpoint)

    return SecretRotateResponse(
        endpoint_id=endpoint.id,
        signing_secret=new_secret,
        secret_grace_until=endpoint.secret_grace_until,
    )



@router.get("/endpoints/{endpoint_id}/circuit", response_model=CircuitStatusResponse)
async def get_endpoint_circuit(
    endpoint_id: uuid.UUID,
    tenant: CurrentTenant,
    db: DBSession,
    redis: RedisClient,
) -> CircuitStatusResponse:
    """Return the live Redis circuit breaker state for an owned endpoint."""
    endpoint = await _get_owned_endpoint(db, endpoint_id, tenant.id)
    try:
        snapshot = await get_circuit_status(redis, endpoint_id=endpoint.id)
    except (RedisError, OSError) as exc:
        logger.warning("Redis unavailable reading circuit for %s: %s", endpoint.id, exc)
        return CircuitStatusResponse(
            endpoint_id=endpoint.id,
            state=CircuitState.CLOSED,
            failures=0,
            opened_until_ms=0,
            probe_inflight=False,
            redis_available=False,
        )

    return CircuitStatusResponse(
        endpoint_id=endpoint.id,
        state=snapshot.state,
        failures=snapshot.failures,
        opened_until_ms=snapshot.opened_until_ms,
        probe_inflight=snapshot.probe_inflight,
        redis_available=True,
    )


@router.post("/endpoints/{endpoint_id}/circuit/reset", response_model=CircuitStatusResponse)
async def reset_endpoint_circuit(
    endpoint_id: uuid.UUID,
    tenant: CurrentTenant,
    db: DBSession,
    redis: RedisClient,
) -> CircuitStatusResponse:
    """Manually reset an endpoint circuit breaker back to CLOSED."""
    endpoint = await _get_owned_endpoint(db, endpoint_id, tenant.id)
    try:
        await record_circuit_success(redis, endpoint_id=endpoint.id)
    except (RedisError, OSError) as exc:
        logger.warning("Redis unavailable resetting circuit for %s: %s", endpoint.id, exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Redis unavailable; cannot reset circuit state",
        ) from exc

    return CircuitStatusResponse(
        endpoint_id=endpoint.id,
        state=CircuitState.CLOSED,
        failures=0,
        opened_until_ms=0,
        probe_inflight=False,
        redis_available=True,
    )