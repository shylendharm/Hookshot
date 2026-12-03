from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis import get_redis
from app.core.security import hash_api_key, verify_api_key
from app.db.session import get_db
from app.models import Tenant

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