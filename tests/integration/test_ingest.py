import asyncio
from collections.abc import AsyncGenerator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import AsyncSessionLocal, engine, get_db
from app.main import app
from app.models import Endpoint, EventStatus, Tenant, WebhookEvent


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
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


async def _setup_tenant_and_endpoint(
    ac: AsyncClient,
    *,
    name: str = "Acme",
    url: str = "https://merchant.example.com/hook",
) -> tuple[str, str, str]:
    tenant_resp = await ac.post("/api/v1/tenants", json={"name": name})
    assert tenant_resp.status_code == 201
    tenant_data = tenant_resp.json()
    api_key = tenant_data["api_key"]

    ep_resp = await ac.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"url": url},
    )
    assert ep_resp.status_code == 201
    return tenant_data["id"], api_key, ep_resp.json()["id"]


async def test_ingest_persists_event_and_returns_202(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, api_key, ep_id = await _setup_tenant_and_endpoint(client)

    response = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Idempotency-Key": "  pay_100  ",
            "X-Correlation-ID": "trace-ingest-99",
        },
        json={
            "event_type": "  payment.captured  ",
            "payload": {"order_id": "ord_1", "amount": 500},
            "ordering_key": "  ord_1  ",
            "headers": {"X-Source": "checkout"},
        },
    )

    assert response.status_code == 202
    assert response.headers["X-Correlation-ID"] == "trace-ingest-99"
    body = response.json()
    assert body["endpoint_id"] == ep_id
    assert body["correlation_id"] == "trace-ingest-99"
    assert body["status"] == EventStatus.PENDING.value
    assert body["deduplicated"] is False

    event = (
        await db_session.execute(select(WebhookEvent).where(WebhookEvent.id == body["event_id"]))
    ).scalar_one()
    assert event.idempotency_key == "pay_100"
    assert event.ordering_key == "ord_1"
    assert event.event_type == "payment.captured"
    assert event.headers == {"X-Source": "checkout"}
    assert event.attempt_count == 0


async def test_ingest_deduplicates_repeated_idempotency_key(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, api_key, ep_id = await _setup_tenant_and_endpoint(client)
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Idempotency-Key": "retry-key-1",
        "X-Correlation-ID": "first-trace",
    }
    payload = {"event_type": "order.created", "payload": {"id": 1}}

    first = await client.post(f"/api/v1/ingest/{ep_id}", headers=headers, json=payload)
    second = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers={**headers, "X-Correlation-ID": "second-trace"},
        json=payload,
    )

    assert first.status_code == 202
    assert second.status_code == 202
    assert first.json()["deduplicated"] is False
    assert second.json()["deduplicated"] is True
    assert second.json()["event_id"] == first.json()["event_id"]
    assert second.json()["correlation_id"] == "first-trace"

    count = (
        await db_session.execute(
            select(func.count()).select_from(WebhookEvent).where(WebhookEvent.endpoint_id == ep_id)
        )
    ).scalar_one()
    assert count == 1


async def test_ingest_allows_same_idempotency_key_across_different_endpoints(
    client: AsyncClient,
) -> None:
    _, api_key, ep_1 = await _setup_tenant_and_endpoint(
        client, url="https://billing.example.com/hook"
    )
    ep_2 = (
        await client.post(
            "/api/v1/endpoints",
            headers={"Authorization": f"Bearer {api_key}"},
            json={"url": "https://analytics.example.com/hook"},
        )
    ).json()["id"]

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Idempotency-Key": "shared-evt-42",
    }
    body = {"event_type": "user.upgraded", "payload": {"plan": "pro"}}

    r1 = await client.post(f"/api/v1/ingest/{ep_1}", headers=headers, json=body)
    r2 = await client.post(f"/api/v1/ingest/{ep_2}", headers=headers, json=body)

    assert r1.status_code == 202 and r1.json()["deduplicated"] is False
    assert r2.status_code == 202 and r2.json()["deduplicated"] is False
    assert r1.json()["event_id"] != r2.json()["event_id"]


async def test_ingest_without_idempotency_key_creates_multiple_events(
    client: AsyncClient,
) -> None:
    _, api_key, ep_id = await _setup_tenant_and_endpoint(client)
    headers = {"Authorization": f"Bearer {api_key}"}
    body = {"event_type": "heartbeat", "payload": {"ok": True}}

    r1 = await client.post(f"/api/v1/ingest/{ep_id}", headers=headers, json=body)
    r2 = await client.post(f"/api/v1/ingest/{ep_id}", headers=headers, json=body)

    assert r1.status_code == 202 and r2.status_code == 202
    assert r1.json()["event_id"] != r2.json()["event_id"]


async def test_ingest_security_and_paused_endpoint_guards(
    client: AsyncClient,
) -> None:
    _, api_key_a, ep_a = await _setup_tenant_and_endpoint(client, name="Tenant A")
    _, api_key_b, _ = await _setup_tenant_and_endpoint(client, name="Tenant B")
    body = {"event_type": "order.paid", "payload": {"ok": True}}

    unauth = await client.post(f"/api/v1/ingest/{ep_a}", json=body)
    assert unauth.status_code == 401

    cross_tenant = await client.post(
        f"/api/v1/ingest/{ep_a}",
        headers={"Authorization": f"Bearer {api_key_b}"},
        json=body,
    )
    assert cross_tenant.status_code == 404

    pause = await client.patch(
        f"/api/v1/endpoints/{ep_a}",
        headers={"Authorization": f"Bearer {api_key_a}"},
        json={"is_active": False},
    )
    assert pause.status_code == 200

    paused_ingest = await client.post(
        f"/api/v1/ingest/{ep_a}",
        headers={"Authorization": f"Bearer {api_key_a}"},
        json=body,
    )
    assert paused_ingest.status_code == 409


@pytest.mark.parametrize(
    ("extra_headers", "body"),
    [
        ({}, {"event_type": "   ", "payload": {"a": 1}}),
        ({}, {"event_type": "ok", "payload": {"a": 1}, "ordering_key": "   "}),
        ({}, {"event_type": "ok", "payload": {"blob": "x" * 270_000}}),
        (
            {},
            {
                "event_type": "ok",
                "payload": {"a": 1},
                "headers": {f"X-H-{i}": "v" for i in range(21)},
            },
        ),
        (
            {},
            {
                "event_type": "ok",
                "payload": {"a": 1},
                "headers": {"X-Hookshot-Signature": "spoof"},
            },
        ),
        (
            {},
            {
                "event_type": "ok",
                "payload": {"a": 1},
                "headers": {"X-Correlation-ID": "spoof"},
            },
        ),
        (
            {},
            {
                "event_type": "ok",
                "payload": {"a": 1},
                "headers": {"X-Custom": "bad\nvalue"},
            },
        ),
        ({"Idempotency-Key": "   "}, {"event_type": "ok", "payload": {"a": 1}}),
        ({"Idempotency-Key": "k" * 256}, {"event_type": "ok", "payload": {"a": 1}}),
    ],
)
async def test_ingest_validation_rejects_malformed_inputs(
    client: AsyncClient,
    extra_headers: dict[str, str],
    body: dict[str, object],
) -> None:
    _, api_key, ep_id = await _setup_tenant_and_endpoint(client)
    resp = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers={"Authorization": f"Bearer {api_key}", **extra_headers},
        json=body,
    )
    assert resp.status_code == 422


async def test_concurrent_duplicate_ingest_creates_single_row() -> None:
    """Fire 5 simultaneous identical requests over real DB pools to prove atomicity."""
    app.dependency_overrides.clear()
    tenant_id: str | None = None
    ep_id: str | None = None

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as ac:
            tenant_id, api_key, ep_id = await _setup_tenant_and_endpoint(
                ac, name="Concurrent Acme"
            )
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Idempotency-Key": "race-key-999",
            }
            payload = {"event_type": "payment.settled", "payload": {"amount": 999}}

            responses = await asyncio.gather(
                *[
                    ac.post(f"/api/v1/ingest/{ep_id}", headers=headers, json=payload)
                    for _ in range(5)
                ]
            )

        assert all(r.status_code == 202 for r in responses)
        bodies = [r.json() for r in responses]
        event_ids = {b["event_id"] for b in bodies}
        assert len(event_ids) == 1
        assert sum(1 for b in bodies if b["deduplicated"] is False) == 1
        assert sum(1 for b in bodies if b["deduplicated"] is True) == 4

        async with AsyncSessionLocal() as verify_db:
            row_count = (
                await verify_db.execute(
                    select(func.count())
                    .select_from(WebhookEvent)
                    .where(WebhookEvent.endpoint_id == ep_id)
                )
            ).scalar_one()
            assert row_count == 1
    finally:
        if ep_id is not None and tenant_id is not None:
            async with AsyncSessionLocal() as cleanup_db:
                await cleanup_db.execute(
                    delete(WebhookEvent).where(WebhookEvent.endpoint_id == ep_id)
                )
                await cleanup_db.execute(delete(Endpoint).where(Endpoint.id == ep_id))
                await cleanup_db.execute(delete(Tenant).where(Tenant.id == tenant_id))
                await cleanup_db.commit()
        await engine.dispose()