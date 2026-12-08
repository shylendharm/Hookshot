import uuid
from collections.abc import AsyncGenerator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.providers import (
    compute_raw_hmac_sha256,
    verify_github_signature,
    verify_razorpay_signature,
)
from app.db.session import engine, get_db
from app.main import app
from app.models import Endpoint, EventStatus, Tenant, WebhookEvent
from app.schemas.ingest import MAX_PAYLOAD_BYTES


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
    client: AsyncClient,
    *,
    name: str = "Provider Corp",
) -> tuple[uuid.UUID, uuid.UUID, str]:
    """Provision a tenant and outbound endpoint, returning (tenant_id, endpoint_id, secret)."""
    t_resp = await client.post("/api/v1/tenants", json={"name": name})
    assert t_resp.status_code == 201
    t_data = t_resp.json()

    ep_resp = await client.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {t_data['api_key']}"},
        json={"url": "https://merchant.example.com/hook"},
    )
    assert ep_resp.status_code == 201
    ep_data = ep_resp.json()
    return uuid.UUID(t_data["id"]), uuid.UUID(ep_data["id"]), ep_data["signing_secret"]


def test_provider_signature_helper_edge_cases() -> None:
    with pytest.raises(ValueError, match="empty"):
        compute_raw_hmac_sha256("", b"{}")

    raw = b'{"ping":true}'
    digest = compute_raw_hmac_sha256("sec", raw)

    assert verify_github_signature(
        secret="sec",
        raw_body=raw,
        signature_header=f"sha256={digest.upper()}",
    )
    assert not verify_github_signature(secret="sec", raw_body=raw, signature_header=None)
    assert not verify_github_signature(secret="sec", raw_body=raw, signature_header=digest)
    assert not verify_github_signature(
        secret="sec",
        raw_body=raw,
        signature_header="sha256=short",
    )

    assert verify_razorpay_signature(secret="sec", raw_body=raw, signature_header=digest)
    assert not verify_razorpay_signature(secret="sec", raw_body=raw, signature_header="")


async def test_github_webhook_valid_persists_and_deduplicates(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, endpoint_id, secret = await _create_tenant_and_endpoint(client, name="GitHub Corp")
    raw_body = b'{"action": "opened", "number": 42}'
    sig = f"sha256={compute_raw_hmac_sha256(secret, raw_body)}"

    headers = {
        "Content-Type": "application/json",
        "X-Hub-Signature-256": sig,
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": "gh-deliv-1001",
    }

    first = await client.post(
        f"/api/v1/ingest/github/{endpoint_id}",
        content=raw_body,
        headers=headers,
    )
    assert first.status_code == 202
    first_data = first.json()
    assert first_data["deduplicated"] is False
    assert first_data["status"] == EventStatus.PENDING.value

    stored = (
        await db_session.execute(
            select(WebhookEvent).where(WebhookEvent.id == first_data["event_id"])
        )
    ).scalar_one()
    assert stored.event_type == "github.pull_request"
    assert stored.idempotency_key == "gh-deliv-1001"
    assert stored.payload == {"action": "opened", "number": 42}
    assert stored.headers == {
        "X-Webhook-Provider": "github",
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": "gh-deliv-1001",
    }

    duplicate = await client.post(
        f"/api/v1/ingest/github/{endpoint_id}",
        content=raw_body,
        headers=headers,
    )
    assert duplicate.status_code == 202
    dup_data = duplicate.json()
    assert dup_data["deduplicated"] is True
    assert dup_data["event_id"] == first_data["event_id"]

    count = await db_session.scalar(
        select(func.count(WebhookEvent.id)).where(WebhookEvent.endpoint_id == endpoint_id)
    )
    assert count == 1


async def test_razorpay_webhook_valid_persists_and_deduplicates(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, endpoint_id, secret = await _create_tenant_and_endpoint(client, name="Razorpay Corp")
    raw_body = b'{"event":"payment.captured","payload":{"payment":{"id":"pay_123"}}}'
    sig = compute_raw_hmac_sha256(secret, raw_body)

    headers = {
        "Content-Type": "application/json",
        "X-Razorpay-Signature": sig,
        "X-Razorpay-Event-Id": "rzp_evt_9001",
    }

    first = await client.post(
        f"/api/v1/ingest/razorpay/{endpoint_id}",
        content=raw_body,
        headers=headers,
    )
    assert first.status_code == 202
    first_data = first.json()
    assert first_data["deduplicated"] is False

    stored = (
        await db_session.execute(
            select(WebhookEvent).where(WebhookEvent.id == first_data["event_id"])
        )
    ).scalar_one()
    assert stored.event_type == "payment.captured"
    assert stored.idempotency_key == "rzp_evt_9001"
    assert stored.headers == {
        "X-Webhook-Provider": "razorpay",
        "X-Razorpay-Event-Id": "rzp_evt_9001",
    }

    duplicate = await client.post(
        f"/api/v1/ingest/razorpay/{endpoint_id}",
        content=raw_body,
        headers=headers,
    )
    assert duplicate.status_code == 202
    assert duplicate.json()["deduplicated"] is True
    assert duplicate.json()["event_id"] == first_data["event_id"]


@pytest.mark.parametrize(
    ("provider", "sig_header", "signed_body", "sent_body", "extra_headers"),
    [
        (
            "github",
            "X-Hub-Signature-256",
            b'{"action":"opened"}',
            b'{"action": "opened"}',
            {"X-GitHub-Event": "issues"},
        ),
        (
            "github",
            "X-Hub-Signature-256",
            b'{"action":"opened"}',
            b'{"action":"closed"}',
            {"X-GitHub-Event": "issues"},
        ),
        (
            "razorpay",
            "X-Razorpay-Signature",
            b'{"event":"payment.failed"}',
            b'{"event":"payment.captured"}',
            {},
        ),
        (
            "razorpay",
            "X-Razorpay-Signature",
            b'{"event":"payment.failed"}',
            b'{"event": "payment.failed"}',
            {},
        ),
    ],
)
async def test_provider_rejects_tampered_or_reformatted_raw_bytes(
    client: AsyncClient,
    provider: str,
    sig_header: str,
    signed_body: bytes,
    sent_body: bytes,
    extra_headers: dict[str, str],
) -> None:
    _, endpoint_id, secret = await _create_tenant_and_endpoint(
        client,
        name=f"Tamper-{provider}-{uuid.uuid4().hex[:6]}",
    )
    sig_hex = compute_raw_hmac_sha256(secret, signed_body)
    sig_value = f"sha256={sig_hex}" if provider == "github" else sig_hex

    resp = await client.post(
        f"/api/v1/ingest/{provider}/{endpoint_id}",
        content=sent_body,
        headers={"Content-Type": "application/json", sig_header: sig_value, **extra_headers},
    )
    assert resp.status_code == 401


async def test_provider_missing_or_wrong_secret_returns_401(client: AsyncClient) -> None:
    _, endpoint_id, _ = await _create_tenant_and_endpoint(client, name="BadSig Corp")
    raw_body = b'{"event":"order.paid"}'

    missing_gh = await client.post(
        f"/api/v1/ingest/github/{endpoint_id}",
        content=raw_body,
        headers={"X-GitHub-Event": "push"},
    )
    assert missing_gh.status_code == 401

    wrong_rzp = await client.post(
        f"/api/v1/ingest/razorpay/{endpoint_id}",
        content=raw_body,
        headers={"X-Razorpay-Signature": compute_raw_hmac_sha256("wrong_secret", raw_body)},
    )
    assert wrong_rzp.status_code == 401


async def test_provider_guardrails_endpoint_tenant_and_payload_validation(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    # Unknown provider rejected by FastAPI path Literal
    unknown_provider = await client.post(f"/api/v1/ingest/stripe/{uuid.uuid4()}", content=b"{}")
    assert unknown_provider.status_code == 422

    # Unknown endpoint returns 404
    missing_ep = await client.post(f"/api/v1/ingest/github/{uuid.uuid4()}", content=b"{}")
    assert missing_ep.status_code == 404

    tenant_id, endpoint_id, secret = await _create_tenant_and_endpoint(client, name="Guard Corp")

    # Signed non-JSON body -> 422
    bad_json = b"not-valid-json"
    assert (
        await client.post(
            f"/api/v1/ingest/razorpay/{endpoint_id}",
            content=bad_json,
            headers={"X-Razorpay-Signature": compute_raw_hmac_sha256(secret, bad_json)},
        )
    ).status_code == 422

    # Signed JSON array (not object) -> 422
    json_array = b"[1, 2, 3]"
    assert (
        await client.post(
            f"/api/v1/ingest/razorpay/{endpoint_id}",
            content=json_array,
            headers={"X-Razorpay-Signature": compute_raw_hmac_sha256(secret, json_array)},
        )
    ).status_code == 422

    # GitHub missing X-GitHub-Event -> 422
    valid_json = b'{"ok":true}'
    assert (
        await client.post(
            f"/api/v1/ingest/github/{endpoint_id}",
            content=valid_json,
            headers={"X-Hub-Signature-256": f"sha256={compute_raw_hmac_sha256(secret, valid_json)}"},
        )
    ).status_code == 422

    # Razorpay missing 'event' field -> 422
    assert (
        await client.post(
            f"/api/v1/ingest/razorpay/{endpoint_id}",
            content=valid_json,
            headers={"X-Razorpay-Signature": compute_raw_hmac_sha256(secret, valid_json)},
        )
    ).status_code == 422

    # Oversized body (>256 KB) -> 422 before JSON parse
    oversized = b'{"blob":"' + (b"x" * MAX_PAYLOAD_BYTES) + b'"}'
    assert (
        await client.post(
            f"/api/v1/ingest/razorpay/{endpoint_id}",
            content=oversized,
        )
    ).status_code == 422

    # Paused endpoint -> 409
    endpoint = (
        await db_session.execute(select(Endpoint).where(Endpoint.id == endpoint_id))
    ).scalar_one()
    endpoint.is_active = False
    await db_session.flush()

    rzp_body = b'{"event":"payment.captured"}'
    assert (
        await client.post(
            f"/api/v1/ingest/razorpay/{endpoint_id}",
            content=rzp_body,
            headers={"X-Razorpay-Signature": compute_raw_hmac_sha256(secret, rzp_body)},
        )
    ).status_code == 409

    # Inactive tenant -> 403
    tenant = (await db_session.execute(select(Tenant).where(Tenant.id == tenant_id))).scalar_one()
    tenant.is_active = False
    await db_session.flush()

    assert (
        await client.post(
            f"/api/v1/ingest/razorpay/{endpoint_id}",
            content=rzp_body,
            headers={"X-Razorpay-Signature": compute_raw_hmac_sha256(secret, rzp_body)},
        )
    ).status_code == 403