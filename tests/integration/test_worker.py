import asyncio
import hashlib

import httpx
from httpx import ASGITransport, AsyncClient
from pytest_mock import MockerFixture
from sqlalchemy import delete, select

from app.core.logging import get_correlation_id
from app.db.session import AsyncSessionLocal, engine
from app.main import app
from app.models import DeliveryAttempt, Endpoint, EventStatus, Tenant, WebhookEvent
from app.workers.delivery_worker import run_worker_loop, run_worker_tick


async def _cleanup_endpoint_tree(tenant_id: object, ep_id: object) -> None:
    """Delete test rows in child-to-parent order respecting ON DELETE RESTRICT."""
    async with AsyncSessionLocal() as cleanup_db:
        event_ids_subq = select(WebhookEvent.id).where(WebhookEvent.endpoint_id == ep_id)
        await cleanup_db.execute(
            delete(DeliveryAttempt).where(DeliveryAttempt.event_id.in_(event_ids_subq))
        )
        await cleanup_db.execute(delete(WebhookEvent).where(WebhookEvent.endpoint_id == ep_id))
        await cleanup_db.execute(delete(Endpoint).where(Endpoint.id == ep_id))
        await cleanup_db.execute(delete(Tenant).where(Tenant.id == tenant_id))
        await cleanup_db.commit()


async def test_end_to_end_ingest_to_worker_delivery() -> None:
    app.dependency_overrides.clear()
    tenant_id = None
    ep_id = None
    received: list[httpx.Request] = []

    def receiver_handler(request: httpx.Request) -> httpx.Response:
        received.append(request)
        return httpx.Response(200, json={"accepted": True})

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as api:
            tenant_resp = await api.post("/api/v1/tenants", json={"name": "E2E Tenant"})
            assert tenant_resp.status_code == 201
            tenant_id = tenant_resp.json()["id"]
            api_key = tenant_resp.json()["api_key"]

            ep_resp = await api.post(
                "/api/v1/endpoints",
                headers={"Authorization": f"Bearer {api_key}"},
                json={"url": "https://receiver.example.com/e2e"},
            )
            assert ep_resp.status_code == 201
            ep_id = ep_resp.json()["id"]

            ingest_resp = await api.post(
                f"/api/v1/ingest/{ep_id}",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Idempotency-Key": "e2e-key-1",
                    "X-Correlation-ID": "e2e-trace-1",
                },
                json={"event_type": "order.paid", "payload": {"order_id": 77}},
            )
            assert ingest_resp.status_code == 202
            event_id = ingest_resp.json()["event_id"]

        async with httpx.AsyncClient(transport=httpx.MockTransport(receiver_handler)) as worker_http:
            processed = await run_worker_tick(
                http_client=worker_http,
                worker_id="worker-e2e",
                reclaim_stale=True,
            )
            second_tick = await run_worker_tick(
                http_client=worker_http,
                worker_id="worker-e2e",
            )

        assert processed == 1
        assert second_tick == 0
        assert len(received) == 1
        assert received[0].headers["x-correlation-id"] == "e2e-trace-1"
        assert received[0].headers["x-hookshot-event-id"] == event_id

        async with AsyncSessionLocal() as verify_db:
            event = (
                await verify_db.execute(select(WebhookEvent).where(WebhookEvent.id == event_id))
            ).scalar_one()
            assert event.status == EventStatus.DELIVERED.value
            assert event.attempt_count == 1
            assert event.locked_at is None

            attempt = (
                await verify_db.execute(
                    select(DeliveryAttempt).where(DeliveryAttempt.event_id == event_id)
                )
            ).scalar_one()
            assert attempt.http_status_code == 200
            assert attempt.worker_id == "worker-e2e"
    finally:
        if tenant_id is not None and ep_id is not None:
            await _cleanup_endpoint_tree(tenant_id, ep_id)
        await engine.dispose()


async def test_worker_tick_isolates_task_exceptions_and_sets_correlation_id(
    mocker: MockerFixture,
) -> None:
    tenant_id = None
    ep_id = None
    seen_correlations: list[str | None] = []

    try:
        async with AsyncSessionLocal() as setup_db:
            tenant = Tenant(
                name="Isolation Tenant",
                api_key_hash=hashlib.sha256(b"iso-key").hexdigest(),
                api_key_prefix="hk_iso",
            )
            setup_db.add(tenant)
            await setup_db.flush()

            ep = Endpoint(
                tenant_id=tenant.id,
                url="https://receiver.example.com/iso",
                signing_secret_encrypted="encrypted-secret",
            )
            setup_db.add(ep)
            await setup_db.flush()

            e1 = WebhookEvent(
                endpoint_id=ep.id,
                correlation_id="corr-boom",
                event_type="ping",
                payload={"n": 1},
            )
            e2 = WebhookEvent(
                endpoint_id=ep.id,
                correlation_id="corr-ok",
                event_type="ping",
                payload={"n": 2},
            )
            setup_db.add_all([e1, e2])
            await setup_db.commit()
            tenant_id, ep_id = tenant.id, ep.id

        async def fake_deliver_event(**kwargs: object) -> EventStatus:
            ev = kwargs["event"]
            assert isinstance(ev, WebhookEvent)
            seen_correlations.append(get_correlation_id())
            if ev.correlation_id == "corr-boom":
                raise RuntimeError("Simulated unexpected delivery bug")
            return EventStatus.DELIVERED

        mocker.patch(
            "app.workers.delivery_worker.deliver_event",
            side_effect=fake_deliver_event,
        )

        async with httpx.AsyncClient() as worker_http:
            processed = await run_worker_tick(
                http_client=worker_http,
                worker_id="worker-iso",
            )

        assert processed == 2
        assert set(seen_correlations) == {"corr-boom", "corr-ok"}
        assert get_correlation_id() is None
    finally:
        if tenant_id is not None and ep_id is not None:
            await _cleanup_endpoint_tree(tenant_id, ep_id)
        await engine.dispose()


async def test_worker_loop_idles_and_stops_gracefully() -> None:
    stop_event = asyncio.Event()
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200))
    ) as worker_http:
        task = asyncio.create_task(
            run_worker_loop(
                stop_event=stop_event,
                poll_interval=0.05,
                reaper_interval=60.0,
                http_client=worker_http,
                worker_id="worker-graceful",
            )
        )
        await asyncio.sleep(0.08)
        stop_event.set()
        await asyncio.wait_for(task, timeout=2.0)

    assert task.done()


async def test_worker_loop_survives_transient_tick_error(mocker: MockerFixture) -> None:
    stop_event = asyncio.Event()
    call_count = 0

    async def flaky_tick(**_kwargs: object) -> int:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise RuntimeError("Temporary DB connection drop")
        stop_event.set()
        return 0

    mocker.patch("app.workers.delivery_worker.run_worker_tick", side_effect=flaky_tick)

    async with httpx.AsyncClient() as worker_http:
        await asyncio.wait_for(
            run_worker_loop(
                stop_event=stop_event,
                poll_interval=0.02,
                http_client=worker_http,
                worker_id="worker-resilient",
            ),
            timeout=2.0,
        )

    assert call_count == 2