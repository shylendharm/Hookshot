import asyncio
import uuid
from collections.abc import AsyncGenerator

import pytest
from redis.asyncio import Redis

from app.core.redis import close_redis, get_redis_client
from app.services.circuit_breaker import (
    CircuitState,
    check_circuit,
    circuit_breaker_key,
    get_circuit_status,
    record_circuit_failure,
    record_circuit_success,
)


@pytest.fixture
async def redis_client() -> AsyncGenerator[Redis, None]:
    """Provide a live Redis client and close the pool after each test."""
    client = get_redis_client()
    yield client
    await close_redis()


async def test_circuit_starts_closed_and_success_resets_state(
    redis_client: Redis,
) -> None:
    ep = uuid.uuid4()
    try:
        initial = await check_circuit(redis_client, endpoint_id=ep, now_ms=1000)
        assert initial.allowed is True
        assert initial.state == CircuitState.CLOSED
        assert initial.failures == 0

        status = await get_circuit_status(redis_client, endpoint_id=ep)
        assert status.state == CircuitState.CLOSED
        assert status.failures == 0
        assert status.probe_inflight is False

        await record_circuit_failure(
            redis_client, endpoint_id=ep, failure_threshold=3, now_ms=1100
        )
        second = await record_circuit_failure(
            redis_client, endpoint_id=ep, failure_threshold=3, now_ms=1200
        )
        assert second.state == CircuitState.CLOSED
        assert second.failures == 2
        assert (await check_circuit(redis_client, endpoint_id=ep, now_ms=1300)).allowed is True

        final_state = await record_circuit_success(redis_client, endpoint_id=ep)
        assert final_state == CircuitState.CLOSED
        assert await redis_client.exists(circuit_breaker_key(ep)) == 0
        assert (await get_circuit_status(redis_client, endpoint_id=ep)).failures == 0
    finally:
        await redis_client.delete(circuit_breaker_key(ep))


async def test_circuit_trips_open_enforces_cooldown_then_recovers(
    redis_client: Redis,
) -> None:
    ep = uuid.uuid4()
    try:
        for offset in range(3):
            res = await record_circuit_failure(
                redis_client,
                endpoint_id=ep,
                failure_threshold=3,
                cooldown_ms=10_000,
                now_ms=1000 + offset,
            )

        assert res.state == CircuitState.OPEN
        assert res.failures == 3
        assert res.retry_after_ms == 10_000

        mid_open = await check_circuit(
            redis_client, endpoint_id=ep, cooldown_ms=10_000, now_ms=5000
        )
        assert (mid_open.allowed, mid_open.state, mid_open.retry_after_ms) == (
            False,
            CircuitState.OPEN,
            6002,
        )

        almost_ready = await check_circuit(
            redis_client, endpoint_id=ep, cooldown_ms=10_000, now_ms=11_001
        )
        assert (almost_ready.allowed, almost_ready.state, almost_ready.retry_after_ms) == (
            False,
            CircuitState.OPEN,
            1,
        )

        probe = await check_circuit(
            redis_client, endpoint_id=ep, cooldown_ms=10_000, now_ms=11_002
        )
        assert (probe.allowed, probe.state, probe.retry_after_ms) == (
            True,
            CircuitState.HALF_OPEN,
            0,
        )

        snapshot = await get_circuit_status(redis_client, endpoint_id=ep)
        assert snapshot.state == CircuitState.HALF_OPEN
        assert snapshot.probe_inflight is True

        await record_circuit_success(redis_client, endpoint_id=ep)
        recovered = await check_circuit(redis_client, endpoint_id=ep, now_ms=11_500)
        assert (recovered.allowed, recovered.state, recovered.failures) == (
            True,
            CircuitState.CLOSED,
            0,
        )
    finally:
        await redis_client.delete(circuit_breaker_key(ep))


async def test_half_open_probe_failure_reopens_circuit(redis_client: Redis) -> None:
    ep = uuid.uuid4()
    try:
        await record_circuit_failure(
            redis_client,
            endpoint_id=ep,
            failure_threshold=1,
            cooldown_ms=5000,
            now_ms=1000,
        )

        probe = await check_circuit(
            redis_client, endpoint_id=ep, cooldown_ms=5000, now_ms=6000
        )
        assert probe.allowed is True
        assert probe.state == CircuitState.HALF_OPEN

        reopened = await record_circuit_failure(
            redis_client,
            endpoint_id=ep,
            failure_threshold=1,
            cooldown_ms=5000,
            now_ms=6100,
        )
        assert reopened.state == CircuitState.OPEN
        assert reopened.retry_after_ms == 5000

        blocked = await check_circuit(
            redis_client, endpoint_id=ep, cooldown_ms=5000, now_ms=8000
        )
        assert (blocked.allowed, blocked.state, blocked.retry_after_ms) == (
            False,
            CircuitState.OPEN,
            3100,
        )
    finally:
        await redis_client.delete(circuit_breaker_key(ep))


async def test_concurrent_half_open_allows_only_single_probe(
    redis_client: Redis,
) -> None:
    ep = uuid.uuid4()
    try:
        await record_circuit_failure(
            redis_client,
            endpoint_id=ep,
            failure_threshold=1,
            cooldown_ms=5000,
            now_ms=1000,
        )

        results = await asyncio.gather(
            *[
                check_circuit(
                    redis_client,
                    endpoint_id=ep,
                    cooldown_ms=5000,
                    probe_lease_ms=4000,
                    now_ms=6000,
                )
                for _ in range(10)
            ]
        )

        allowed = [r for r in results if r.allowed]
        blocked = [r for r in results if not r.allowed]
        assert len(allowed) == 1
        assert allowed[0].state == CircuitState.HALF_OPEN
        assert len(blocked) == 9
        assert all(r.state == CircuitState.HALF_OPEN and r.retry_after_ms == 4000 for r in blocked)
    finally:
        await redis_client.delete(circuit_breaker_key(ep))


async def test_half_open_stale_probe_lease_recovers_after_crash(
    redis_client: Redis,
) -> None:
    ep = uuid.uuid4()
    try:
        await record_circuit_failure(
            redis_client,
            endpoint_id=ep,
            failure_threshold=1,
            cooldown_ms=5000,
            now_ms=1000,
        )

        # Worker 1 grabs probe with 4000ms lease and crashes
        probe_1 = await check_circuit(
            redis_client,
            endpoint_id=ep,
            cooldown_ms=5000,
            probe_lease_ms=4000,
            now_ms=6000,
        )
        assert probe_1.allowed is True

        # 1ms before lease expires, Worker 2 is still blocked
        still_locked = await check_circuit(
            redis_client,
            endpoint_id=ep,
            cooldown_ms=5000,
            probe_lease_ms=4000,
            now_ms=9999,
        )
        assert (still_locked.allowed, still_locked.retry_after_ms) == (False, 1)

        # At exact lease expiration, Worker 2 takes over the probe cleanly
        probe_2 = await check_circuit(
            redis_client,
            endpoint_id=ep,
            cooldown_ms=5000,
            probe_lease_ms=4000,
            now_ms=10_000,
        )
        assert (probe_2.allowed, probe_2.state) == (True, CircuitState.HALF_OPEN)
    finally:
        await redis_client.delete(circuit_breaker_key(ep))


async def test_circuit_breaker_isolates_endpoints_sets_ttl_and_validates(
    redis_client: Redis,
) -> None:
    ep_a = uuid.uuid4()
    ep_b = uuid.uuid4()
    try:
        await record_circuit_failure(
            redis_client, endpoint_id=ep_a, failure_threshold=1, cooldown_ms=5000
        )
        assert (await check_circuit(redis_client, endpoint_id=ep_a)).allowed is False
        assert (await check_circuit(redis_client, endpoint_id=ep_b)).allowed is True
        assert await redis_client.pttl(circuit_breaker_key(ep_a)) > 0

        with pytest.raises(ValueError, match="cooldown_ms"):
            await check_circuit(redis_client, endpoint_id=ep_a, cooldown_ms=0)
        with pytest.raises(ValueError, match="probe_lease_ms"):
            await check_circuit(redis_client, endpoint_id=ep_a, probe_lease_ms=0)
        with pytest.raises(ValueError, match="now_ms"):
            await check_circuit(redis_client, endpoint_id=ep_a, now_ms=-1)
        with pytest.raises(ValueError, match="failure_threshold"):
            await record_circuit_failure(redis_client, endpoint_id=ep_a, failure_threshold=0)
        with pytest.raises(ValueError, match="cooldown_ms"):
            await record_circuit_failure(redis_client, endpoint_id=ep_a, cooldown_ms=0)
        with pytest.raises(ValueError, match="now_ms"):
            await record_circuit_failure(redis_client, endpoint_id=ep_a, now_ms=-1)
    finally:
        await redis_client.delete(circuit_breaker_key(ep_a), circuit_breaker_key(ep_b))