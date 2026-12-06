import hashlib
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pytest_mock import MockerFixture
from redis.asyncio import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis import close_redis, get_redis_client
from app.core.security import encrypt_secret
from app.core.signing import SIGNATURE_HEADER, verify_webhook_signature
from app.db.session import AsyncSessionLocal, engine
from app.main import app
from app.models import DeliveryAttempt, Endpoint, EventStatus, Tenant, WebhookEvent
from app.services.circuit_breaker import (
    CircuitState,
    circuit_breaker_key,
    get_circuit_status,
)
from app.services.delivery_service import deliver_event
from app.services.rate_limiter import rate_limit_key
from app.workers.delivery_worker import run_worker_tick


@pytest.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide a savepoint-backed async DB session rolled back after each test."""
    async with engine.connect() as conn:
        trans = await conn.begin()
        async with AsyncSession(
            bind=conn,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        ) as session:
            yield session
        await trans.rollback()
    await engine.dispose()


@pytest.fixture
async def redis_client() -> AsyncGenerator[Redis, None]:
    """Provide a live Redis client and close the pool after each test."""
    client = get_redis_client()
    yield client
    await close_redis()


async def _seed_endpoint_and_events(
    db: AsyncSession,
    *,
    suffix: str,
    count: int,
    rate_limit_per_sec: int = 50,
) -> tuple[Endpoint, list[WebhookEvent]]:
    tenant = Tenant(
        name=f"Resilience Tenant {suffix}",
        api_key_hash=hashlib.sha256(f"res-{suffix}".encode()).hexdigest(),
        api_key_prefix=f"hk_{suffix}"[:16],
    )
    db.add(tenant)
    await db.flush()

    endpoint = Endpoint(
        tenant_id=tenant.id,
        url=f"https://receiver.example.com/resilience/{suffix}",
        signing_secret_encrypted=encrypt_secret(f"whsec_res_{suffix}"),
        rate_limit_per_sec=rate_limit_per_sec,
        timeout_ms=2500,
    )
    db.add(endpoint)
    await db.flush()

    events: list[WebhookEvent] = []
    for idx in range(count):
        ev = WebhookEvent(
            endpoint_id=endpoint.id,
            correlation_id=f"corr-{suffix}-{idx}",
            event_type="order.updated",
            payload={"idx": idx},
            status=EventStatus.PROCESSING.value,
            locked_at=datetime.now(UTC),
        )
        db.add(ev)
        events.append(ev)
    await db.flush()
    for ev in events:
        ev.endpoint = endpoint
    return endpoint, events


async def test_e2e_worker_signs_outbound_payload_verifiable_by_receiver(
    redis_client: Redis,
) -> None:
    app.dependency_overrides.clear()
    tenant_id = None
    ep_id = None
    received: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        received.append(request)
        return httpx.Response(200, json={"ok": True})

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as api:
            t_resp = await api.post("/api/v1/tenants", json={"name": "Signed E2E"})
            tenant_id = t_resp.json()["id"]
            api_key = t_resp.json()["api_key"]

            ep_resp = await api.post(
                "/api/v1/endpoints",
                headers={"Authorization": f"Bearer {api_key}"},
                json={"url": "https://receiver.example.com/signed-e2e"},
            )
            ep_id = ep_resp.json()["id"]
            signing_secret = ep_resp.json()["signing_secret"]

            ing_resp = await api.post(
                f"/api/v1/ingest/{ep_id}",
                headers={"Authorization": f"Bearer {api_key}"},
                json={"event_type": "invoice.paid", "payload": {"amount": 420}},
            )
            assert ing_resp.status_code == 202

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            processed = await run_worker_tick(
                http_client=http_client,
                worker_id="worker-signed-e2e",
                redis=redis_client,
            )

        assert processed == 1
        assert len(received) == 1
        req = received[0]
        assert verify_webhook_signature(
            secret=signing_secret,
            body=req.content,
            signature_header=req.headers[SIGNATURE_HEADER],
        )
    finally:
        if ep_id is not None and tenant_id is not None:
            await redis_client.delete(rate_limit_key(ep_id), circuit_breaker_key(ep_id))
            async with AsyncSessionLocal() as cleanup_db:
                ev_ids = select(WebhookEvent.id).where(WebhookEvent.endpoint_id == ep_id)
                await cleanup_db.execute(
                    delete(DeliveryAttempt).where(DeliveryAttempt.event_id.in_(ev_ids))
                )
                await cleanup_db.execute(
                    delete(WebhookEvent).where(WebhookEvent.endpoint_id == ep_id)
                )
                await cleanup_db.execute(delete(Endpoint).where(Endpoint.id == ep_id))
                await cleanup_db.execute(delete(Tenant).where(Tenant.id == tenant_id))
                await cleanup_db.commit()
        await engine.dispose()

async def test_delivery_rate_limit_reschedules_without_burning_attempts(
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    endpoint, events = await _seed_endpoint_and_events(
        db_session,
        suffix="rl",
        count=2,
        rate_limit_per_sec=1,
    )
    http_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(200)

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            s1 = await deliver_event(
                db=db_session,
                http_client=http_client,
                event=events[0],
                worker_id="w-rl",
                redis=redis_client,
            )
            s2 = await deliver_event(
                db=db_session,
                http_client=http_client,
                event=events[1],
                worker_id="w-rl",
                redis=redis_client,
            )

        assert s1 == EventStatus.DELIVERED
        assert s2 == EventStatus.RETRYING
        assert http_calls == 1

        await db_session.refresh(events[1], attribute_names=["status", "attempt_count", "locked_at"])
        assert events[1].status == EventStatus.RETRYING.value
        assert events[1].attempt_count == 0
        assert events[1].locked_at is None
        attempts_e2 = (
            await db_session.execute(
                select(DeliveryAttempt).where(DeliveryAttempt.event_id == events[1].id)
            )
        ).scalars().all()
        assert attempts_e2 == []
    finally:
        await redis_client.delete(rate_limit_key(endpoint.id), circuit_breaker_key(endpoint.id))


async def test_delivery_circuit_breaker_short_circuits_after_failures(
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    endpoint, events = await _seed_endpoint_and_events(
        db_session,
        suffix="cb",
        count=6,
        rate_limit_per_sec=100,
    )
    http_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(500, text="server down")

    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            for ev in events[:5]:
                status = await deliver_event(
                    db=db_session,
                    http_client=http_client,
                    event=ev,
                    worker_id="w-cb",
                    redis=redis_client,
                )
                assert status == EventStatus.RETRYING

            cb_status = await get_circuit_status(redis_client, endpoint_id=endpoint.id)
            assert cb_status.state == CircuitState.OPEN

            blocked_status = await deliver_event(
                db=db_session,
                http_client=http_client,
                event=events[5],
                worker_id="w-cb",
                redis=redis_client,
            )

        assert http_calls == 5
        assert blocked_status == EventStatus.RETRYING
        await db_session.refresh(
            events[5], attribute_names=["status", "attempt_count", "locked_at"]
        )
        assert events[5].attempt_count == 0
        assert events[5].locked_at is None
    finally:
        await redis_client.delete(rate_limit_key(endpoint.id), circuit_breaker_key(endpoint.id))


async def test_delivery_schedules_retry_using_full_jitter_delay(
    db_session: AsyncSession,
    mocker: MockerFixture,
) -> None:
    _, events = await _seed_endpoint_and_events(db_session, suffix="jit", count=1)
    ev = events[0]
    jitter_mock = mocker.patch(
        "app.services.delivery_service.calculate_retry_delay_seconds",
        return_value=15.0,
    )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(503))
    ) as http_client:
        before = datetime.now(UTC)
        status = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=ev,
            worker_id="w-jit",
        )

    assert status == EventStatus.RETRYING
    jitter_mock.assert_called_once_with(1)
    await db_session.refresh(ev, attribute_names=["next_retry_at"])
    assert ev.next_retry_at >= before + timedelta(seconds=10)


async def test_delivery_fails_open_when_redis_is_unavailable(
    db_session: AsyncSession,
) -> None:
    _, events = await _seed_endpoint_and_events(db_session, suffix="failopen", count=2)

    class BrokenRedis:
        def register_script(self, _script: str) -> object:
            async def _boom(**_kwargs: object) -> None:
                raise RedisConnectionError("Simulated Redis outage")

            return _boom

        async def delete(self, *_keys: str) -> None:
            raise RedisConnectionError("Simulated Redis outage")

    responses = iter([httpx.Response(200), httpx.Response(500)])
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: next(responses))
    ) as http_client:
        ok_status = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=events[0],
            worker_id="w-fo",
            redis=BrokenRedis(),  # type: ignore[arg-type]
        )
        fail_status = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=events[1],
            worker_id="w-fo",
            redis=BrokenRedis(),  # type: ignore[arg-type]
        )

    assert ok_status == EventStatus.DELIVERED
    assert fail_status == EventStatus.RETRYING