import logging
import math
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.redis import get_redis
from app.core.security import hash_api_key, verify_api_key
from app.db.session import get_db
from app.models import Tenant
from app.services.rate_limiter import acquire_sliding_window_limit

logger = logging.getLogger(__name__)

DBSession = Annotated[AsyncSession, Depends(get_db)]
RedisClient = Annotated[Redis, Depends(get_redis)]

_bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_tenant(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    db: DBSession,
) -> Tenant:
    """Authenticate a tenant via Bearer API key and verify active status."""
    auth_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing Bearer API key",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise auth_error

    raw_key = credentials.credentials.strip()
    if not raw_key:
        raise auth_error

    key_hash = hash_api_key(raw_key)
    result = await db.execute(select(Tenant).where(Tenant.api_key_hash == key_hash))
    tenant = result.scalar_one_or_none()

    if tenant is None or not verify_api_key(raw_key, tenant.api_key_hash):
        raise auth_error

    if not tenant.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tenant account is inactive",
        )

    return tenant

CurrentTenant = Annotated[Tenant, Depends(get_current_tenant)]

def extract_client_ip(request: Request) -> str:
    """Extract caller IP safely behind reverse proxies without trusting spoofed prefixes."""
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        candidate = forwarded.split(",")[-1].strip()
        if candidate:
            return candidate
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


async def enforce_api_rate_limit(
    *,
    redis: Redis,
    scope_key: str,
    prod_limit: int,
    window_ms: int = 60_000,
) -> None:
    """Enforce a production sliding-window rate limit, failing open on Redis errors."""
    if get_settings().APP_ENV != "production":
        return

    try:
        result = await acquire_sliding_window_limit(
            redis,
            key=scope_key,
            limit=prod_limit,
            window_ms=window_ms,
        )
    except (RedisError, OSError) as exc:
        logger.warning("API rate limiter unavailable for %s: %s", scope_key, exc)
        return

    if not result.allowed:
        retry_after_sec = max(1, math.ceil(result.retry_after_ms / 1000))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please retry later.",
            headers={"Retry-After": str(retry_after_sec)},
        )