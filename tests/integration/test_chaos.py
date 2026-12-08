import asyncio
import uuid
from collections.abc import AsyncGenerator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pytest_mock import MockerFixture
from redis.asyncio import Redis
from sqlalchemy import delete, func, select

from app.core.config import get_settings
from app.core.redis import close_redis, get_redis_client
from app.core.security import encrypt_secret, generate_api_key, hash_api_key
from app.db.session import AsyncSessionLocal, engine
from app.main import app
from app.models import (
    AIDiagnosis,
    DeliveryAttempt,
    Endpoint,
    EventStatus,
    Tenant,
    WebhookEvent,
)
from app.services.circuit_breaker import (
    CircuitState,
    circuit_breaker_key,
    get_circuit_status,
)
from app.workers.delivery_worker import run_worker_loop, run_worker_tick


@dataclass
class ChaosTracker:
    """Track seeded tenants and Redis keys for deterministic post-test cleanup."""

    tenant_ids: list[uuid.UUID] = field(default_factory=list)
    endpoint_ids: list[uuid.UUID] = field(default_factory=list)


@pytest.fixture
async def chaos_env() -> AsyncGenerator[ChaosTracker, None]:
    """Use real pooled Postgres + Redis without savepoint overrides, cleaning up on exit."""
    app.dependency_overrides.clear()
    tracker = ChaosTracker()
    redis = get_redis_client()

    try:
        yield tracker
    finally:
        for ep_id in tracker.endpoint_ids:
            await redis.delete(circuit_breaker_key(ep_id))

        if tracker.tenant_ids:
            async with AsyncSessionLocal() as cleanup_db:
                ep_subq = select(Endpoint.id).where(Endpoint.tenant_id.in_(tracker.tenant_ids))
                ev_subq = select(WebhookEvent.id).where(WebhookEvent.endpoint_id.in_(ep_subq))

                await cleanup_db.execute(delete(AIDiagnosis).where(AIDiagnosis.event_id.in_(ev_subq)))
                await cleanup_db.execute(
                    delete(DeliveryAttempt).where(DeliveryAttempt.event_id.in_(ev_subq))
                )
                await cleanup_db.execute(delete(WebhookEvent).where(WebhookEvent.endpoint_id.in_(ep_subq)))
                await cleanup_db.execute(delete(Endpoint).where(Endpoint.tenant_id.in_(tracker.tenant_ids)))
                await cleanup_db.execute(delete(Tenant).where(Tenant.id.in_(tracker.tenant_ids)))
                await cleanup_db.commit()

        await close_redis()
        app.dependency_overrides.clear()
        get_settings.cache_clear()
        await engine.dispose()


async def _seed_chaos_tenant(
    tracker: ChaosTracker,
    *,
    name: str,
    event_count: int,
    max_attempts: int = 5,
    rate_limit_per_sec: int = 1000,
) -> tuple[str, Endpoint, list[WebhookEvent]]:
    """Seed committed Postgres records visible to real multi-session worker ticks."""
    raw_key, key_prefix, _ = generate_api_key()
    tenant = Tenant(
        id=uuid.uuid4(),
        name=name,
        api_key_hash=hash_api_key(raw_key),
        api_key_prefix=key_prefix,
        is_active=True,
    )
    endpoint = Endpoint(
        id=uuid.uuid4(),
        tenant_id=tenant.id,
        url="https://chaos-target.example.com/webhook",
        signing_secret_encrypted=encrypt_secret("whsec_chaos_secret"),
        rate_limit_per_sec=rate_limit_per_sec,
        timeout_ms=2000,
        is_active=True,
    )
    events = [
        WebhookEvent(
            id=uuid.uuid4(),
            endpoint_id=endpoint.id,
            correlation_id=f"corr-chaos-{i}",
            event_type="chaos.ping",
            payload={"seq": i},
            headers={},
            status=EventStatus.PENDING.value,
            attempt_count=0,
            max_attempts=max_attempts,
        )
        for i in range(event_count)
    ]

    tracker.tenant_ids.append(tenant.id)
    tracker.endpoint_ids.append(endpoint.id)

    async with AsyncSessionLocal() as db:
        db.add(tenant)
        db.add(endpoint)
        db.add_all(events)
        await db.commit()

    return raw_key, endpoint, events


async def test_chaos_500_storm_opens_circuit_blocks_wire_and_recovers(
    chaos_env: ChaosTracker,
) -> None:
    """5 consecutive 500s open circuit, block 6th event off-wire, then probe & recover."""
    _, endpoint, events = await _seed_chaos_tenant(
        chaos_env,
        name="Chaos Storm Corp",
        event_count=6,
    )
    redis = get_redis_client()
    await redis.delete(circuit_breaker_key(endpoint.id))

    http_calls = 0
    return_status = 500

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(return_status, text="upstream status")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        # First 5 ticks hit downstream and return 500 -> trips circuit breaker OPEN
        for i in range(5):
            claimed = await run_worker_tick(
                http_client=http_client,
                worker_id=f"chaos-w-{i}",
                batch_size=1,
                redis=redis,
            )
            assert claimed == 1

        assert http_calls == 5
        open_snap = await get_circuit_status(redis, endpoint_id=endpoint.id)
        assert open_snap.state == CircuitState.OPEN
        assert open_snap.failures >= 5

        # 6th tick must NOT touch downstream while circuit is OPEN
        claimed_blocked = await run_worker_tick(
            http_client=http_client,
            worker_id="chaos-w-blocked",
            batch_size=1,
            redis=redis,
        )
        assert claimed_blocked == 1
        assert http_calls == 5

        async with AsyncSessionLocal() as check_db:
            ev6 = (
                await check_db.execute(
                    select(WebhookEvent).where(WebhookEvent.id == events[5].id)
                )
            ).scalar_one()
            assert ev6.status == EventStatus.RETRYING.value

        # Simulate cooldown elapsed + downstream recovery to 200 OK
        await redis.hset(circuit_breaker_key(endpoint.id), "opened_until_ms", "1")
        return_status = 200

        async with AsyncSessionLocal() as ready_db:
            probe_event = WebhookEvent(
                id=uuid.uuid4(),
                endpoint_id=endpoint.id,
                correlation_id="corr-chaos-probe",
                event_type="chaos.probe",
                payload={"probe": True},
                headers={},
                status=EventStatus.PENDING.value,
                attempt_count=0,
                max_attempts=5,
            )
            ready_db.add(probe_event)
            await ready_db.commit()

        claimed_probe = await run_worker_tick(
            http_client=http_client,
            worker_id="chaos-w-probe",
            batch_size=1,
            redis=redis,
        )
        assert claimed_probe == 1
        assert http_calls == 6

    closed_snap = await get_circuit_status(redis, endpoint_id=endpoint.id)
    assert closed_snap.state == CircuitState.CLOSED
    assert closed_snap.failures == 0


async def test_chaos_timeouts_exhaust_to_dlq_and_trigger_safe_fallback_triage(
    chaos_env: ChaosTracker,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Network ReadTimeout + ConnectError exhaust max_attempts -> DLQ + fallback diagnosis."""
    monkeypatch.setenv("GEMINI_API_KEY", "")
    get_settings.cache_clear()

    api_key, _, events = await _seed_chaos_tenant(
        chaos_env,
        name="Chaos Timeout Corp",
        event_count=1,
        max_attempts=2,
    )
    event_id = events[0].id
    errors: list[Exception] = [
        httpx.ReadTimeout("Simulated slow consumer"),
        httpx.ConnectError("Simulated DNS / TCP partition"),
    ]
    call_idx = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal call_idx
        exc = errors[min(call_idx, len(errors) - 1)]
        call_idx += 1
        raise exc

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        # Attempt 1 -> RETRYING
        assert await run_worker_tick(http_client=http_client, worker_id="chaos-to-1") == 1

        # Make retry immediately due for deterministic Attempt 2
        async with AsyncSessionLocal() as fast_db:
            ev = (
                await fast_db.execute(select(WebhookEvent).where(WebhookEvent.id == event_id))
            ).scalar_one()
            assert ev.status == EventStatus.RETRYING.value
            ev.next_retry_at = datetime.now(UTC) - timedelta(seconds=1)
            await fast_db.commit()

        # Attempt 2 -> exhausts max_attempts=2 -> FAILED (DLQ)
        assert await run_worker_tick(http_client=http_client, worker_id="chaos-to-2") == 1

    async with AsyncSessionLocal() as verify_db:
        failed_ev = (
            await verify_db.execute(select(WebhookEvent).where(WebhookEvent.id == event_id))
        ).scalar_one()
        assert failed_ev.status == EventStatus.FAILED.value
        assert failed_ev.attempt_count == 2

        attempts = (
            await verify_db.execute(
                select(DeliveryAttempt)
                .where(DeliveryAttempt.event_id == event_id)
                .order_by(DeliveryAttempt.attempt_number.asc())
            )
        ).scalars().all()
        assert len(attempts) == 2
        assert all(a.http_status_code is None and a.error_message for a in attempts)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as api_client:
        triage_resp = await api_client.post(
            f"/api/v1/dlq/{event_id}/diagnose",
            headers={"Authorization": f"Bearer {api_key}"},
        )
    assert triage_resp.status_code == 200
    body = triage_resp.json()
    assert body["degraded"] is True
    assert body["failure_category"] == "DESTINATION_UNAVAILABLE"
    assert body["replay_safety"] == "SAFE_TO_REPLAY"


async def test_chaos_crashed_worker_reaper_and_concurrent_exactly_once_delivery(
    chaos_env: ChaosTracker,
) -> None:
    """Zombie PROCESSING event is reaped and delivered once alongside concurrent workers."""
    _, _, events = await _seed_chaos_tenant(
        chaos_env,
        name="Chaos Reaper Corp",
        event_count=5,
    )
    zombie_id = events[0].id

    # Simulate worker crash mid-PROCESSING 120 seconds ago
    async with AsyncSessionLocal() as crash_db:
        zombie = (
            await crash_db.execute(select(WebhookEvent).where(WebhookEvent.id == zombie_id))
        ).scalar_one()
        zombie.status = EventStatus.PROCESSING.value
        zombie.locked_at = datetime.now(UTC) - timedelta(seconds=120)
        await crash_db.commit()

    redis = get_redis_client()
    delivered_seqs: list[int] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        delivered_seqs.append(1)
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        await asyncio.gather(
            run_worker_tick(
                http_client=http_client,
                worker_id="reaper-w1",
                batch_size=3,
                reclaim_stale=True,
                lease_seconds=60,
                redis=redis,
            ),
            run_worker_tick(
                http_client=http_client,
                worker_id="reaper-w2",
                batch_size=3,
                reclaim_stale=False,
                redis=redis,
            ),
        )

    assert len(delivered_seqs) == 5

    async with AsyncSessionLocal() as check_db:
        statuses = (
            await check_db.execute(
                select(WebhookEvent.status).where(
                    WebhookEvent.id.in_([ev.id for ev in events])
                )
            )
        ).scalars().all()
        assert all(st == EventStatus.DELIVERED.value for st in statuses)

        attempt_total = await check_db.scalar(
            select(func.count(DeliveryAttempt.id)).where(
                DeliveryAttempt.event_id.in_([ev.id for ev in events])
            )
        )
        assert attempt_total == 5


async def test_chaos_redis_outage_fails_open_without_dropping_webhooks(
    chaos_env: ChaosTracker,
) -> None:
    """When Redis is completely unreachable, workers fail open and deliver normally."""
    _, _, events = await _seed_chaos_tenant(
        chaos_env,
        name="Chaos RedisDown Corp",
        event_count=1,
    )
    dead_redis = Redis.from_url(
        "redis://127.0.0.1:6399/0",
        decode_responses=True,
        socket_connect_timeout=0.1,
        socket_timeout=0.1,
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, text="ok")),
        ) as http_client:
            claimed = await run_worker_tick(
                http_client=http_client,
                worker_id="chaos-redis-down",
                batch_size=5,
                redis=dead_redis,
            )
            assert claimed == 1
    finally:
        await dead_redis.aclose()

    async with AsyncSessionLocal() as check_db:
        ev = (
            await check_db.execute(select(WebhookEvent).where(WebhookEvent.id == events[0].id))
        ).scalar_one()
        assert ev.status == EventStatus.DELIVERED.value


async def test_chaos_worker_loop_survives_transient_tick_error(
    chaos_env: ChaosTracker,
    mocker: MockerFixture,
) -> None:
    """A transient failure in run_worker_tick does not terminate run_worker_loop."""
    del chaos_env
    stop_event = asyncio.Event()
    calls = 0

    async def flaky_tick(**_kwargs: object) -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("Simulated transient DB connection reset")
        stop_event.set()
        return 0

    mocker.patch("app.workers.delivery_worker.run_worker_tick", side_effect=flaky_tick)

    async with httpx.AsyncClient() as http_client:
        await asyncio.wait_for(
            run_worker_loop(
                stop_event=stop_event,
                poll_interval=0.01,
                reaper_interval=60.0,
                http_client=http_client,
                redis=get_redis_client(),
                worker_id="chaos-loop-resilient",
            ),
            timeout=5.0,
        )

    assert calls == 2