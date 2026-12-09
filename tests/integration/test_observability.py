import uuid
from collections.abc import AsyncGenerator

import pytest
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis import close_redis, get_redis, get_redis_client
from app.core.security import encrypt_secret
from app.db.session import engine, get_db
from app.main import app
from app.models import (
    AIDiagnosis,
    DeliveryAttempt,
    Endpoint,
    EventStatus,
    FailureCategory,
    ReplaySafety,
    WebhookEvent,
)
from app.services.circuit_breaker import (
    CircuitState,
    circuit_breaker_key,
    record_circuit_failure,
)
from app.services.event_service import list_tenant_events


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
async def client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    """Provide an AsyncClient wired to the rolled-back DB session."""

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()
    await close_redis()


async def test_endpoint_circuit_status_reset_idor_and_redis_outage(
    client: AsyncClient,
) -> None:
    t_a = await client.post("/api/v1/tenants", json={"name": "Circuit A"})
    key_a = t_a.json()["api_key"]
    t_b = await client.post("/api/v1/tenants", json={"name": "Circuit B"})
    key_b = t_b.json()["api_key"]

    ep_resp = await client.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {key_a}"},
        json={"url": "https://merchant.example.com/circuit"},
    )
    ep_id = uuid.UUID(ep_resp.json()["id"])

    redis = get_redis_client()
    await redis.delete(circuit_breaker_key(ep_id))

    try:
        # Unauthenticated -> 401
        assert (await client.get(f"/api/v1/endpoints/{ep_id}/circuit")).status_code == 401

        # Fresh endpoint -> CLOSED, 0 failures
        fresh = await client.get(
            f"/api/v1/endpoints/{ep_id}/circuit",
            headers={"Authorization": f"Bearer {key_a}"},
        )
        assert fresh.status_code == 200
        assert fresh.json() == {
            "endpoint_id": str(ep_id),
            "state": CircuitState.CLOSED.value,
            "failures": 0,
            "opened_until_ms": 0,
            "probe_inflight": False,
            "redis_available": True,
        }

        # Trip circuit breaker OPEN with 5 failures
        for _ in range(5):
            await record_circuit_failure(redis, endpoint_id=ep_id, failure_threshold=5)

        opened = await client.get(
            f"/api/v1/endpoints/{ep_id}/circuit",
            headers={"Authorization": f"Bearer {key_a}"},
        )
        assert opened.status_code == 200
        assert opened.json()["state"] == CircuitState.OPEN.value
        assert opened.json()["failures"] == 5
        assert opened.json()["opened_until_ms"] > 0

        # IDOR protection: tenant B cannot inspect or reset tenant A's circuit
        assert (
            await client.get(
                f"/api/v1/endpoints/{ep_id}/circuit",
                headers={"Authorization": f"Bearer {key_b}"},
            )
        ).status_code == 404
        assert (
            await client.post(
                f"/api/v1/endpoints/{ep_id}/circuit/reset",
                headers={"Authorization": f"Bearer {key_b}"},
            )
        ).status_code == 404

        # Manual reset restores CLOSED
        reset = await client.post(
            f"/api/v1/endpoints/{ep_id}/circuit/reset",
            headers={"Authorization": f"Bearer {key_a}"},
        )
        assert reset.status_code == 200
        assert reset.json()["state"] == CircuitState.CLOSED.value
        assert reset.json()["failures"] == 0

        after_reset = await client.get(
            f"/api/v1/endpoints/{ep_id}/circuit",
            headers={"Authorization": f"Bearer {key_a}"},
        )
        assert after_reset.json()["state"] == CircuitState.CLOSED.value

        # Simulate Redis outage: GET degrades to 200 redis_available=False, POST returns 503
        dead_redis = Redis.from_url(
            "redis://127.0.0.1:6399/0",
            decode_responses=True,
            socket_connect_timeout=0.1,
            socket_timeout=0.1,
        )
        app.dependency_overrides[get_redis] = lambda: dead_redis
        try:
            degraded_get = await client.get(
                f"/api/v1/endpoints/{ep_id}/circuit",
                headers={"Authorization": f"Bearer {key_a}"},
            )
            assert degraded_get.status_code == 200
            assert degraded_get.json()["redis_available"] is False

            failed_reset = await client.post(
                f"/api/v1/endpoints/{ep_id}/circuit/reset",
                headers={"Authorization": f"Bearer {key_a}"},
            )
            assert failed_reset.status_code == 503
        finally:
            app.dependency_overrides.pop(get_redis, None)
            await dead_redis.aclose()
    finally:
        await redis.delete(circuit_breaker_key(ep_id))


async def test_metrics_events_feed_detail_filtering_and_idor(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    t_a = await client.post("/api/v1/tenants", json={"name": "Obs A"})
    key_a = t_a.json()["api_key"]
    auth_a = {"Authorization": f"Bearer {key_a}"}

    t_b = await client.post("/api/v1/tenants", json={"name": "Obs B"})
    key_b = t_b.json()["api_key"]
    auth_b = {"Authorization": f"Bearer {key_b}"}

    # Fresh tenant starts with zeroes
    empty_metrics = await client.get("/api/v1/metrics", headers=auth_a)
    assert empty_metrics.status_code == 200
    assert empty_metrics.json()["total_events"] == 0

    ep_1 = uuid.UUID(
        (
            await client.post(
                "/api/v1/endpoints",
                headers=auth_a,
                json={"url": "https://obs.example.com/1"},
            )
        ).json()["id"]
    )
    ep_2_row = Endpoint(
        tenant_id=uuid.UUID(t_a.json()["id"]),
        url="https://obs.example.com/2",
        signing_secret_encrypted=encrypt_secret("whsec_paused"),
        is_active=False,
    )
    ep_b = uuid.UUID(
        (
            await client.post(
                "/api/v1/endpoints",
                headers=auth_b,
                json={"url": "https://obs-b.example.com/hook"},
            )
        ).json()["id"]
    )
    db_session.add(ep_2_row)
    await db_session.flush()

    ev_pending = WebhookEvent(
        endpoint_id=ep_1,
        correlation_id="corr-obs-1",
        event_type="order.created",
        payload={"step": 1},
        headers={},
        status=EventStatus.PENDING.value,
    )
    ev_processing = WebhookEvent(
        endpoint_id=ep_1,
        correlation_id="corr-obs-2",
        event_type="order.updated",
        payload={"step": 2},
        headers={},
        status=EventStatus.PROCESSING.value,
    )
    ev_retrying = WebhookEvent(
        endpoint_id=ep_1,
        correlation_id="corr-obs-3",
        event_type="order.retried",
        payload={"step": 3},
        headers={},
        status=EventStatus.RETRYING.value,
        attempt_count=1,
    )
    ev_delivered = WebhookEvent(
        endpoint_id=ep_2_row.id,
        correlation_id="corr-obs-4",
        event_type="invoice.paid",
        payload={"step": 4},
        headers={"X-Custom": "yes"},
        status=EventStatus.DELIVERED.value,
        attempt_count=1,
    )
    ev_failed = WebhookEvent(
        endpoint_id=ep_1,
        correlation_id="corr-obs-5",
        event_type="invoice.failed",
        payload={"step": 5},
        headers={},
        status=EventStatus.FAILED.value,
        attempt_count=5,
        max_attempts=5,
    )
    ev_other_tenant = WebhookEvent(
        endpoint_id=ep_b,
        correlation_id="corr-obs-b",
        event_type="other.event",
        payload={"step": 99},
        headers={},
        status=EventStatus.FAILED.value,
    )
    db_session.add_all(
        [ev_pending, ev_processing, ev_retrying, ev_delivered, ev_failed, ev_other_tenant]
    )
    await db_session.flush()

    db_session.add_all(
        [
            DeliveryAttempt(
                event_id=ev_delivered.id,
                attempt_number=1,
                http_status_code=200,
                latency_ms=34,
                response_body="ok",
                worker_id="obs-w1",
            ),
            DeliveryAttempt(
                event_id=ev_failed.id,
                attempt_number=1,
                http_status_code=503,
                latency_ms=112,
                response_body="maintenance",
                worker_id="obs-w1",
            ),
            AIDiagnosis(
                event_id=ev_failed.id,
                failure_category=FailureCategory.DESTINATION_UNAVAILABLE.value,
                replay_safety=ReplaySafety.SAFE_TO_REPLAY.value,
                root_cause="Target returned 503 maintenance.",
                suggested_fix="Confirm service health, then replay.",
                model_name="gemini-3.5-flash-lite",
            ),
        ]
    )
    await db_session.commit()

    # Tenant-scoped metrics exclude Tenant B completely
    metrics = (await client.get("/api/v1/metrics", headers=auth_a)).json()
    assert metrics == {
        "total_endpoints": 2,
        "active_endpoints": 1,
        "total_events": 5,
        "pending_events": 1,
        "processing_events": 1,
        "retrying_events": 1,
        "delivered_events": 1,
        "failed_events": 1,
    }

    # All events list + pagination
    all_events = (await client.get("/api/v1/events?limit=2&offset=0", headers=auth_a)).json()
    assert all_events["total"] == 5
    assert len(all_events["items"]) == 2

    # Filter by status and endpoint_id
    delivered_only = (
        await client.get(
            f"/api/v1/events?status=DELIVERED&endpoint_id={ep_2_row.id}",
            headers=auth_a,
        )
    ).json()
    assert delivered_only["total"] == 1
    assert delivered_only["items"][0]["id"] == str(ev_delivered.id)

    # Event detail without AI diagnosis
    deliv_detail = (
        await client.get(f"/api/v1/events/{ev_delivered.id}", headers=auth_a)
    ).json()
    assert deliv_detail["ai_diagnosis"] is None
    assert len(deliv_detail["attempts"]) == 1
    assert deliv_detail["attempts"][0]["http_status_code"] == 200

    # Event detail with cached AI diagnosis
    fail_detail = (
        await client.get(f"/api/v1/events/{ev_failed.id}", headers=auth_a)
    ).json()
    assert fail_detail["ai_diagnosis"]["cached"] is True
    assert fail_detail["ai_diagnosis"]["failure_category"] == "DESTINATION_UNAVAILABLE"

    # Auth + IDOR guards
    assert (await client.get("/api/v1/metrics")).status_code == 401
    assert (await client.get("/api/v1/events")).status_code == 401
    assert (
        await client.get(f"/api/v1/events/{ev_failed.id}", headers=auth_b)
    ).status_code == 404



async def test_observability_validation_missing_resources_and_service_bounds(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    t_resp = await client.post("/api/v1/tenants", json={"name": "Obs Edge Corp"})
    auth = {"Authorization": f"Bearer {t_resp.json()['api_key']}"}
    missing_id = uuid.uuid4()

    # Unauthenticated circuit reset -> 401
    assert (await client.post(f"/api/v1/endpoints/{missing_id}/circuit/reset")).status_code == 401

    # Nonexistent resource UUIDs -> 404
    assert (
        await client.get(f"/api/v1/endpoints/{missing_id}/circuit", headers=auth)
    ).status_code == 404
    assert (
        await client.post(f"/api/v1/endpoints/{missing_id}/circuit/reset", headers=auth)
    ).status_code == 404
    assert (await client.get(f"/api/v1/events/{missing_id}", headers=auth)).status_code == 404

    # Invalid query params -> 422
    for bad_query in (
        "/api/v1/events?status=NOT_A_STATUS",
        "/api/v1/events?limit=0",
        "/api/v1/events?limit=101",
        "/api/v1/events?offset=-1",
    ):
        assert (await client.get(bad_query, headers=auth)).status_code == 422

    # Service-level defensive validation
    with pytest.raises(ValueError, match="limit"):
        await list_tenant_events(db=db_session, tenant_id=missing_id, limit=0)
    with pytest.raises(ValueError, match="offset"):
        await list_tenant_events(db=db_session, tenant_id=missing_id, offset=-1)