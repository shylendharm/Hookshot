import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.providers import compute_raw_hmac_sha256
from app.core.signing import SIGNATURE_HEADER, verify_webhook_signature
from app.core.subscriptions import matches_subscribed_events, normalize_subscribed_events
from app.db.session import engine, get_db
from app.main import app
from app.models import Endpoint, EventStatus, WebhookEvent
from app.services.delivery_service import deliver_event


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


def test_subscription_normalization_and_matching_unit() -> None:
    normalized = normalize_subscribed_events([" payment.* ", "payment.*", "github.push"])
    assert normalized == ["payment.*", "github.push"]
    assert matches_subscribed_events("payment.captured", normalized)
    assert matches_subscribed_events("github.push", normalized)
    assert not matches_subscribed_events("github.ping", normalized)
    assert matches_subscribed_events("anything.at.all", [])

    with pytest.raises(ValueError, match="whitespace"):
        normalize_subscribed_events(["bad pattern"])
    with pytest.raises(ValueError, match="between 1"):
        normalize_subscribed_events(["   "])


async def test_delivery_honors_retry_after_header_on_429(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    t_resp = await client.post("/api/v1/tenants", json={"name": "RetryAfter Corp"})
    api_key = t_resp.json()["api_key"]
    ep_resp = await client.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"url": "https://downstream.example.com/hook"},
    )
    endpoint_id = uuid.UUID(ep_resp.json()["id"])

    ingest_resp = await client.post(
        f"/api/v1/ingest/{endpoint_id}",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"event_type": "order.created", "payload": {"id": 1}},
    )
    event_id = uuid.UUID(ingest_resp.json()["event_id"])
    event = (
        await db_session.execute(
            select(WebhookEvent)
            .options(selectinload(WebhookEvent.endpoint))
            .where(WebhookEvent.id == event_id)
        )
    ).scalar_one()

    def rate_limit_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            429,
            headers={"Retry-After": "90"},
            text="Too Many Requests",
        )

    before_call = datetime.now(UTC)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(rate_limit_handler),
    ) as http_client:
        next_status = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=event,
            worker_id="retry-after-w1",
            redis=None,
        )

    assert next_status == EventStatus.RETRYING
    refreshed = (
        await db_session.execute(select(WebhookEvent).where(WebhookEvent.id == event_id))
    ).scalar_one()
    assert refreshed.next_retry_at >= before_call + timedelta(seconds=85)


async def test_secret_rotation_grace_window_expiry_and_emergency_cutover(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    t_a = await client.post("/api/v1/tenants", json={"name": "Rotate Corp"})
    key_a = t_a.json()["api_key"]
    t_b = await client.post("/api/v1/tenants", json={"name": "Other Rotate Corp"})
    key_b = t_b.json()["api_key"]

    ep_resp = await client.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {key_a}"},
        json={"url": "https://merchant.example.com/rotated"},
    )
    ep_id = ep_resp.json()["id"]
    secret_v1 = ep_resp.json()["signing_secret"]

    # IDOR check: tenant B cannot rotate tenant A's secret
    idor = await client.post(
        f"/api/v1/endpoints/{ep_id}/rotate-secret",
        headers={"Authorization": f"Bearer {key_b}"},
    )
    assert idor.status_code == 404

    # Rotate with 1-hour grace window -> both v1 and v2 signatures must be emitted
    rot_1 = await client.post(
        f"/api/v1/endpoints/{ep_id}/rotate-secret",
        headers={"Authorization": f"Bearer {key_a}"},
        json={"grace_period_seconds": 3600},
    )
    assert rot_1.status_code == 200
    secret_v2 = rot_1.json()["signing_secret"]
    assert secret_v2 != secret_v1
    assert rot_1.json()["secret_grace_until"] is not None

    captured_headers: list[tuple[str, bytes]] = []

    def capture_handler(request: httpx.Request) -> httpx.Response:
        captured_headers.append((request.headers[SIGNATURE_HEADER], request.content))
        return httpx.Response(200, text="ok")

    async def send_once(idx: int) -> None:
        ing = await client.post(
            f"/api/v1/ingest/{ep_id}",
            headers={"Authorization": f"Bearer {key_a}"},
            json={"event_type": "ping", "payload": {"seq": idx}},
        )
        ev = (
            await db_session.execute(
                select(WebhookEvent)
                .options(selectinload(WebhookEvent.endpoint))
                .where(WebhookEvent.id == uuid.UUID(ing.json()["event_id"]))
            )
        ).scalar_one()
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(capture_handler),
        ) as http_client:
            await deliver_event(
                db=db_session,
                http_client=http_client,
                event=ev,
                worker_id="rot-w1",
                redis=None,
            )

    await send_once(1)
    sig_during_grace, body_1 = captured_headers[0]
    assert verify_webhook_signature(secret=secret_v2, body=body_1, signature_header=sig_during_grace)
    assert verify_webhook_signature(secret=secret_v1, body=body_1, signature_header=sig_during_grace)

    # Expire grace window -> only secret_v2 validates
    endpoint_row = (
        await db_session.execute(select(Endpoint).where(Endpoint.id == uuid.UUID(ep_id)))
    ).scalar_one()
    endpoint_row.secret_grace_until = datetime.now(UTC) - timedelta(seconds=5)
    await db_session.flush()

    await send_once(2)
    sig_after_grace, body_2 = captured_headers[1]
    assert verify_webhook_signature(secret=secret_v2, body=body_2, signature_header=sig_after_grace)
    assert not verify_webhook_signature(
        secret=secret_v1,
        body=body_2,
        signature_header=sig_after_grace,
    )

    # Immediate emergency cutover (grace_period_seconds=0) revokes secret_v2 at once
    rot_2 = await client.post(
        f"/api/v1/endpoints/{ep_id}/rotate-secret",
        headers={"Authorization": f"Bearer {key_a}"},
        json={"grace_period_seconds": 0},
    )
    assert rot_2.status_code == 200
    assert rot_2.json()["secret_grace_until"] is None
    secret_v3 = rot_2.json()["signing_secret"]

    await send_once(3)
    sig_cutover, body_3 = captured_headers[2]
    assert verify_webhook_signature(secret=secret_v3, body=body_3, signature_header=sig_cutover)
    assert not verify_webhook_signature(secret=secret_v2, body=body_3, signature_header=sig_cutover)


async def test_event_type_subscription_filtering_on_native_and_provider_ingest(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    t_resp = await client.post("/api/v1/tenants", json={"name": "Filter Corp"})
    api_key = t_resp.json()["api_key"]
    ep_resp = await client.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {api_key}"},
        json={
            "url": "https://merchant.example.com/filtered",
            "subscribed_events": ["payment.*", "github.pull_request"],
        },
    )
    assert ep_resp.status_code == 201
    ep_data = ep_resp.json()
    ep_id = ep_data["id"]
    secret = ep_data["signing_secret"]
    assert ep_data["subscribed_events"] == ["payment.*", "github.pull_request"]

    # Matching native event queues normally
    matched = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"event_type": "payment.captured", "payload": {"amt": 500}},
    )
    assert matched.status_code == 202
    assert matched.json()["filtered"] is False
    assert matched.json()["event_id"] is not None

    # Unmatched native event returns 202 with filtered=True and writes zero rows
    unmatched = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"event_type": "user.login", "payload": {"u": 1}},
    )
    assert unmatched.status_code == 202
    assert unmatched.json()["filtered"] is True
    assert unmatched.json()["event_id"] is None
    assert unmatched.json()["status"] is None

    # Unmatched GitHub event (github.ping) returns 202 filtered without failing provider
    gh_ping = b'{"zen":"keep it simple"}'
    gh_resp = await client.post(
        f"/api/v1/ingest/github/{ep_id}",
        content=gh_ping,
        headers={
            "X-GitHub-Event": "ping",
            "X-Hub-Signature-256": f"sha256={compute_raw_hmac_sha256(secret, gh_ping)}",
        },
    )
    assert gh_resp.status_code == 202
    assert gh_resp.json()["filtered"] is True

    # Only 1 event persisted in webhook_events
    count = await db_session.scalar(
        select(func.count(WebhookEvent.id)).where(
            WebhookEvent.endpoint_id == uuid.UUID(ep_id)
        )
    )
    assert count == 1

    # Clearing subscription list via PATCH turns endpoint back into catch-all
    patch_resp = await client.patch(
        f"/api/v1/endpoints/{ep_id}",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"subscribed_events": []},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["subscribed_events"] == []

    now_accepted = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"event_type": "user.login", "payload": {"u": 2}},
    )
    assert now_accepted.status_code == 202
    assert now_accepted.json()["filtered"] is False



async def test_rotation_defaults_consecutive_eviction_and_subscription_bounds(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    t_resp = await client.post("/api/v1/tenants", json={"name": "EdgeBounds Corp"})
    key = t_resp.json()["api_key"]
    auth = {"Authorization": f"Bearer {key}"}

    # Subscription validation bounds -> 422
    assert (
        await client.post(
            "/api/v1/endpoints",
            headers=auth,
            json={
                "url": "https://edge.example.com/1",
                "subscribed_events": [f"evt.{i}" for i in range(51)],
            },
        )
    ).status_code == 422
    assert (
        await client.post(
            "/api/v1/endpoints",
            headers=auth,
            json={
                "url": "https://edge.example.com/1",
                "subscribed_events": ["a" * 129],
            },
        )
    ).status_code == 422
    assert (
        await client.post(
            "/api/v1/endpoints",
            headers=auth,
            json={
                "url": "https://edge.example.com/1",
                "subscribed_events": ["bad event"],
            },
        )
    ).status_code == 422

    # Case-sensitive pattern matching: "Payment.Captured" != "payment.*"
    ep_resp = await client.post(
        "/api/v1/endpoints",
        headers=auth,
        json={"url": "https://edge.example.com/hook", "subscribed_events": ["payment.*"]},
    )
    assert ep_resp.status_code == 201
    ep_id = ep_resp.json()["id"]
    secret_v1 = ep_resp.json()["signing_secret"]

    mismatch_case = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers=auth,
        json={"event_type": "Payment.Captured", "payload": {"id": 1}},
    )
    assert mismatch_case.status_code == 202
    assert mismatch_case.json()["filtered"] is True

    # Invalid grace bounds -> 422
    assert (
        await client.post(
            f"/api/v1/endpoints/{ep_id}/rotate-secret",
            headers=auth,
            json={"grace_period_seconds": -1},
        )
    ).status_code == 422
    assert (
        await client.post(
            f"/api/v1/endpoints/{ep_id}/rotate-secret",
            headers=auth,
            json={"grace_period_seconds": 604801},
        )
    ).status_code == 422

    # Rotate with NO body -> defaults to 24h grace window
    rot_default = await client.post(f"/api/v1/endpoints/{ep_id}/rotate-secret", headers=auth)
    assert rot_default.status_code == 200
    secret_v2 = rot_default.json()["signing_secret"]
    assert rot_default.json()["secret_grace_until"] is not None

    # Consecutive rotation (v1 -> v2 -> v3) evicts v1 so only v2 and v3 verify
    rot_second = await client.post(f"/api/v1/endpoints/{ep_id}/rotate-secret", headers=auth)
    assert rot_second.status_code == 200
    secret_v3 = rot_second.json()["signing_secret"]

    # Switch endpoint to catch-all so test event queues cleanly
    await client.patch(
        f"/api/v1/endpoints/{ep_id}",
        headers=auth,
        json={"subscribed_events": []},
    )
    ing = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers=auth,
        json={"event_type": "payment.captured", "payload": {"ok": True}},
    )
    ev = (
        await db_session.execute(
            select(WebhookEvent)
            .options(selectinload(WebhookEvent.endpoint))
            .where(WebhookEvent.id == uuid.UUID(ing.json()["event_id"]))
        )
    ).scalar_one()

    captured: list[tuple[str, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((request.headers[SIGNATURE_HEADER], request.content))
        return httpx.Response(200, text="ok")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        await deliver_event(
            db=db_session,
            http_client=http_client,
            event=ev,
            worker_id="edge-w1",
            redis=None,
        )

    sig_hdr, body = captured[0]
    assert verify_webhook_signature(secret=secret_v3, body=body, signature_header=sig_hdr)
    assert verify_webhook_signature(secret=secret_v2, body=body, signature_header=sig_hdr)
    assert not verify_webhook_signature(secret=secret_v1, body=body, signature_header=sig_hdr)