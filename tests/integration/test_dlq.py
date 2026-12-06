import asyncio
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis import close_redis, get_redis_client
from app.core.security import encrypt_secret
from app.db.session import AsyncSessionLocal, engine, get_db
from app.main import app
from app.models import DeliveryAttempt, Endpoint, EventStatus, Tenant, WebhookEvent
from app.services.circuit_breaker import circuit_breaker_key
from app.services.dlq_service import list_dlq_events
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
async def client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    """Provide an AsyncClient wired to the rolled-back DB session."""

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _create_tenant_and_endpoint(
    ac: AsyncClient,
    *,
    name: str,
    url: str = "https://receiver.example.com/dlq",
) -> tuple[str, str, str]:
    t_resp = await ac.post("/api/v1/tenants", json={"name": name})
    assert t_resp.status_code == 201
    api_key = t_resp.json()["api_key"]
    tenant_id = t_resp.json()["id"]

    ep_resp = await ac.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"url": url},
    )
    assert ep_resp.status_code == 201
    return tenant_id, api_key, ep_resp.json()["id"]


async def _seed_event(
    db: AsyncSession,
    *,
    endpoint_id: object,
    corr: str,
    status: EventStatus,
    attempt_count: int = 5,
    max_attempts: int = 5,
) -> WebhookEvent:
    ev = WebhookEvent(
        endpoint_id=endpoint_id,  # type: ignore[arg-type]
        correlation_id=corr,
        event_type="payment.failed",
        payload={"corr": corr},
        headers={"X-Source": "billing"},
        status=status.value,
        attempt_count=attempt_count,
        max_attempts=max_attempts,
    )
    db.add(ev)
    await db.flush()
    return ev


async def _cleanup_tree(tenant_id: object, ep_id: object) -> None:
    redis_client = get_redis_client()
    await redis_client.delete(rate_limit_key(ep_id), circuit_breaker_key(ep_id))  # type: ignore[arg-type]
    await close_redis()
    async with AsyncSessionLocal() as cleanup_db:
        ev_ids = select(WebhookEvent.id).where(WebhookEvent.endpoint_id == ep_id)
        await cleanup_db.execute(
            delete(DeliveryAttempt).where(DeliveryAttempt.event_id.in_(ev_ids))
        )
        await cleanup_db.execute(delete(WebhookEvent).where(WebhookEvent.endpoint_id == ep_id))
        await cleanup_db.execute(delete(Endpoint).where(Endpoint.id == ep_id))
        await cleanup_db.execute(delete(Tenant).where(Tenant.id == tenant_id))
        await cleanup_db.commit()
    await engine.dispose()


async def test_list_dlq_filters_scopes_and_paginates(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, api_key_a, ep_a1 = await _create_tenant_and_endpoint(client, name="DLQ Tenant A")
    ep_a2 = (
        await client.post(
            "/api/v1/endpoints",
            headers={"Authorization": f"Bearer {api_key_a}"},
            json={"url": "https://receiver.example.com/dlq-2"},
        )
    ).json()["id"]
    _, _, ep_b = await _create_tenant_and_endpoint(client, name="DLQ Tenant B")

    await _seed_event(db_session, endpoint_id=ep_a1, corr="a1-f1", status=EventStatus.FAILED)
    await _seed_event(db_session, endpoint_id=ep_a1, corr="a1-f2", status=EventStatus.FAILED)
    await _seed_event(db_session, endpoint_id=ep_a2, corr="a2-f1", status=EventStatus.FAILED)
    await _seed_event(db_session, endpoint_id=ep_a1, corr="a1-ok", status=EventStatus.DELIVERED)
    await _seed_event(db_session, endpoint_id=ep_a1, corr="a1-p", status=EventStatus.PENDING)
    await _seed_event(db_session, endpoint_id=ep_b, corr="b-f1", status=EventStatus.FAILED)
    await db_session.commit()

    auth_a = {"Authorization": f"Bearer {api_key_a}"}
    page_1 = await client.get("/api/v1/dlq?limit=2&offset=0", headers=auth_a)
    assert page_1.status_code == 200
    assert page_1.json()["total"] == 3
    assert len(page_1.json()["items"]) == 2

    page_2 = await client.get("/api/v1/dlq?limit=2&offset=2", headers=auth_a)
    assert page_2.status_code == 200
    assert len(page_2.json()["items"]) == 1

    filtered = await client.get(f"/api/v1/dlq?endpoint_id={ep_a1}", headers=auth_a)
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 2
    assert all(item["endpoint_id"] == ep_a1 for item in filtered.json()["items"])

    cross = await client.get(f"/api/v1/dlq?endpoint_id={ep_b}", headers=auth_a)
    assert cross.status_code == 200
    assert cross.json()["total"] == 0
    assert cross.json()["items"] == []

    assert (await client.get("/api/v1/dlq?limit=0", headers=auth_a)).status_code == 422
    assert (await client.get("/api/v1/dlq?limit=101", headers=auth_a)).status_code == 422
    assert (await client.get("/api/v1/dlq?offset=-1", headers=auth_a)).status_code == 422


async def test_get_dlq_detail_orders_attempts_and_blocks_idor(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, api_key_a, ep_a = await _create_tenant_and_endpoint(client, name="Detail A")
    _, api_key_b, _ = await _create_tenant_and_endpoint(client, name="Detail B")

    ev = await _seed_event(db_session, endpoint_id=ep_a, corr="det-1", status=EventStatus.FAILED)
    for num in (3, 1, 2):
        db_session.add(
            DeliveryAttempt(
                event_id=ev.id,
                attempt_number=num,
                http_status_code=503,
                latency_ms=40 + num,
                response_body=f"err-{num}",
                error_message="Destination returned HTTP 503",
                worker_id="w-1",
                attempted_at=datetime.now(UTC),
            )
        )
    await db_session.commit()

    resp_a = await client.get(
        f"/api/v1/dlq/{ev.id}",
        headers={"Authorization": f"Bearer {api_key_a}"},
    )
    assert resp_a.status_code == 200
    body = resp_a.json()
    assert body["payload"] == {"corr": "det-1"}
    assert body["headers"] == {"X-Source": "billing"}
    assert [a["attempt_number"] for a in body["attempts"]] == [1, 2, 3]

    resp_b = await client.get(
        f"/api/v1/dlq/{ev.id}",
        headers={"Authorization": f"Bearer {api_key_b}"},
    )
    assert resp_b.status_code == 404


async def test_replay_guards_auth_idor_status_and_paused_endpoint(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, api_key_a, ep_a = await _create_tenant_and_endpoint(client, name="Guard A")
    _, api_key_b, _ = await _create_tenant_and_endpoint(client, name="Guard B")

    failed_ev = await _seed_event(db_session, endpoint_id=ep_a, corr="g-f", status=EventStatus.FAILED)
    delivered_ev = await _seed_event(
        db_session, endpoint_id=ep_a, corr="g-d", status=EventStatus.DELIVERED, attempt_count=1
    )
    pending_ev = await _seed_event(
        db_session, endpoint_id=ep_a, corr="g-p", status=EventStatus.PENDING, attempt_count=0
    )
    await db_session.commit()

    assert (await client.get("/api/v1/dlq")).status_code == 401
    assert (
        await client.post(
            f"/api/v1/dlq/{failed_ev.id}/replay",
            headers={"Authorization": f"Bearer {api_key_b}"},
        )
    ).status_code == 404

    auth_a = {"Authorization": f"Bearer {api_key_a}"}
    assert (
        await client.post(f"/api/v1/dlq/{delivered_ev.id}/replay", headers=auth_a)
    ).status_code == 409
    assert (
        await client.post(f"/api/v1/dlq/{pending_ev.id}/replay", headers=auth_a)
    ).status_code == 409

    await client.patch(f"/api/v1/endpoints/{ep_a}", headers=auth_a, json={"is_active": False})
    assert (
        await client.post(f"/api/v1/dlq/{failed_ev.id}/replay", headers=auth_a)
    ).status_code == 409


async def test_dlq_service_validates_pagination_bounds(db_session: AsyncSession) -> None:
    with pytest.raises(ValueError, match="limit"):
        await list_dlq_events(db=db_session, tenant_id=None, limit=0)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="offset"):
        await list_dlq_events(db=db_session, tenant_id=None, offset=-1)  # type: ignore[arg-type]


async def test_concurrent_double_replay_allows_only_single_winner() -> None:
    app.dependency_overrides.clear()
    tenant_id = None
    ep_id = None

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            tenant_id, api_key, ep_id = await _create_tenant_and_endpoint(
                ac, name="Concurrent Replay"
            )
            async with AsyncSessionLocal() as setup_db:
                ev = await _seed_event(
                    setup_db,
                    endpoint_id=ep_id,
                    corr="race-replay",
                    status=EventStatus.FAILED,
                    attempt_count=5,
                    max_attempts=5,
                )
                ev_id = ev.id
                await setup_db.commit()

            auth = {"Authorization": f"Bearer {api_key}"}
            responses = await asyncio.gather(
                *[ac.post(f"/api/v1/dlq/{ev_id}/replay", headers=auth) for _ in range(5)]
            )

        statuses = [r.status_code for r in responses]
        assert statuses.count(200) == 1
        assert statuses.count(409) == 4

        async with AsyncSessionLocal() as verify_db:
            updated = (
                await verify_db.execute(select(WebhookEvent).where(WebhookEvent.id == ev_id))
            ).scalar_one()
            assert updated.status == EventStatus.PENDING.value
            assert updated.attempt_count == 5
            assert updated.max_attempts == 10
    finally:
        if tenant_id is not None and ep_id is not None:
            await _cleanup_tree(tenant_id, ep_id)


async def test_dlq_replay_then_worker_delivers_attempt_6_cleanly() -> None:
    app.dependency_overrides.clear()
    tenant_id = None
    ep_id = None

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            tenant_id, api_key, ep_id = await _create_tenant_and_endpoint(
                ac, name="Replay E2E"
            )
            async with AsyncSessionLocal() as setup_db:
                ep_obj = (
                    await setup_db.execute(select(Endpoint).where(Endpoint.id == ep_id))
                ).scalar_one()
                ep_obj.signing_secret_encrypted = encrypt_secret("whsec_replay_e2e")
                ev = await _seed_event(
                    setup_db,
                    endpoint_id=ep_id,
                    corr="e2e-replay",
                    status=EventStatus.FAILED,
                    attempt_count=5,
                    max_attempts=5,
                )
                for num in range(1, 6):
                    setup_db.add(
                        DeliveryAttempt(
                            event_id=ev.id,
                            attempt_number=num,
                            http_status_code=500,
                            latency_ms=30,
                            error_message="Destination returned HTTP 500",
                            worker_id="w-old",
                        )
                    )
                ev_id = ev.id
                await setup_db.commit()

            replay_resp = await ac.post(
                f"/api/v1/dlq/{ev_id}/replay",
                headers={"Authorization": f"Bearer {api_key}"},
            )
            assert replay_resp.status_code == 200
            assert replay_resp.json()["status"] == EventStatus.PENDING.value
            assert replay_resp.json()["attempt_count"] == 5

        redis_client = get_redis_client()
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={"ok": True}))
        ) as worker_http:
            processed = await run_worker_tick(
                http_client=worker_http,
                worker_id="w-replay-new",
                redis=redis_client,
            )

        assert processed == 1
        async with AsyncSessionLocal() as verify_db:
            ev_after = (
                await verify_db.execute(select(WebhookEvent).where(WebhookEvent.id == ev_id))
            ).scalar_one()
            assert ev_after.status == EventStatus.DELIVERED.value
            assert ev_after.attempt_count == 6
            assert ev_after.max_attempts == 10

            attempts = (
                await verify_db.execute(
                    select(DeliveryAttempt)
                    .where(DeliveryAttempt.event_id == ev_id)
                    .order_by(DeliveryAttempt.attempt_number.asc())
                )
            ).scalars().all()
            assert [a.attempt_number for a in attempts] == [1, 2, 3, 4, 5, 6]
            assert attempts[-1].http_status_code == 200
            assert attempts[-1].worker_id == "w-replay-new"
    finally:
        if tenant_id is not None and ep_id is not None:
            await _cleanup_tree(tenant_id, ep_id)