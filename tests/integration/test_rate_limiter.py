import asyncio
import uuid
from collections.abc import AsyncGenerator

import pytest
from redis.asyncio import Redis

from app.core.redis import close_redis, get_redis_client
from app.services.rate_limiter import acquire_rate_limit, rate_limit_key


@pytest.fixture
async def redis_client() -> AsyncGenerator[Redis, None]:
    """Provide a live Redis client and track/clean created rate-limit keys."""
    client = get_redis_client()
    yield client
    await close_redis()


async def test_sliding_window_exact_millisecond_expiration(
    redis_client: Redis,
) -> None:
    ep = uuid.uuid4()
    try:
        r1 = await acquire_rate_limit(
            redis_client, endpoint_id=ep, limit=2, window_ms=1000, now_ms=1000
        )
        r2 = await acquire_rate_limit(
            redis_client, endpoint_id=ep, limit=2, window_ms=1000, now_ms=1400
        )
        r3 = await acquire_rate_limit(
            redis_client, endpoint_id=ep, limit=2, window_ms=1000, now_ms=1600
        )
        r4 = await acquire_rate_limit(
            redis_client, endpoint_id=ep, limit=2, window_ms=1000, now_ms=1999
        )
        r5 = await acquire_rate_limit(
            redis_client, endpoint_id=ep, limit=2, window_ms=1000, now_ms=2000
        )
        r6 = await acquire_rate_limit(
            redis_client, endpoint_id=ep, limit=2, window_ms=1000, now_ms=2001
        )

        assert (r1.allowed, r1.current_count, r1.retry_after_ms) == (True, 1, 0)
        assert (r2.allowed, r2.current_count, r2.retry_after_ms) == (True, 2, 0)
        assert (r3.allowed, r3.current_count, r3.retry_after_ms) == (False, 2, 400)
        assert (r4.allowed, r4.current_count, r4.retry_after_ms) == (False, 2, 1)
        assert (r5.allowed, r5.current_count, r5.retry_after_ms) == (True, 2, 0)
        assert (r6.allowed, r6.current_count, r6.retry_after_ms) == (False, 2, 399)
    finally:
        await redis_client.delete(rate_limit_key(ep))


async def test_sliding_window_prevents_boundary_burst(redis_client: Redis) -> None:
    ep = uuid.uuid4()
    try:
        first_five = [
            await acquire_rate_limit(
                redis_client, endpoint_id=ep, limit=5, window_ms=1000, now_ms=5800
            )
            for _ in range(5)
        ]
        assert all(res.allowed for res in first_five)

        burst_check = await acquire_rate_limit(
            redis_client, endpoint_id=ep, limit=5, window_ms=1000, now_ms=6100
        )
        assert burst_check.allowed is False
        assert burst_check.current_count == 5
        assert burst_check.retry_after_ms == 700
    finally:
        await redis_client.delete(rate_limit_key(ep))


async def test_rate_limiter_isolates_endpoints(redis_client: Redis) -> None:
    ep_a = uuid.uuid4()
    ep_b = uuid.uuid4()
    try:
        await acquire_rate_limit(redis_client, endpoint_id=ep_a, limit=1, now_ms=1000)
        blocked_a = await acquire_rate_limit(
            redis_client, endpoint_id=ep_a, limit=1, now_ms=1100
        )
        allowed_b = await acquire_rate_limit(
            redis_client, endpoint_id=ep_b, limit=1, now_ms=1100
        )

        assert blocked_a.allowed is False
        assert allowed_b.allowed is True
        assert allowed_b.current_count == 1
    finally:
        await redis_client.delete(rate_limit_key(ep_a), rate_limit_key(ep_b))


async def test_concurrent_same_millisecond_requests_stay_atomic(
    redis_client: Redis,
) -> None:
    ep = uuid.uuid4()
    try:
        results = await asyncio.gather(
            *[
                acquire_rate_limit(
                    redis_client,
                    endpoint_id=ep,
                    limit=5,
                    window_ms=1000,
                    now_ms=5000,
                )
                for _ in range(20)
            ]
        )

        allowed_count = sum(1 for r in results if r.allowed)
        blocked_count = sum(1 for r in results if not r.allowed)
        assert allowed_count == 5
        assert blocked_count == 15
    finally:
        await redis_client.delete(rate_limit_key(ep))


async def test_rate_limiter_sets_ttl_and_validates_inputs(
    redis_client: Redis,
) -> None:
    ep = uuid.uuid4()
    try:
        res = await acquire_rate_limit(redis_client, endpoint_id=ep, limit=3, window_ms=2000)
        assert res.allowed is True
        pttl = await redis_client.pttl(rate_limit_key(ep))
        assert 0 < pttl <= 2000

        with pytest.raises(ValueError, match="limit"):
            await acquire_rate_limit(redis_client, endpoint_id=ep, limit=0)
        with pytest.raises(ValueError, match="window_ms"):
            await acquire_rate_limit(redis_client, endpoint_id=ep, limit=1, window_ms=0)
        with pytest.raises(ValueError, match="now_ms"):
            await acquire_rate_limit(redis_client, endpoint_id=ep, limit=1, now_ms=-1)
    finally:
        await redis_client.delete(rate_limit_key(ep))