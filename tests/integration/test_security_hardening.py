import socket
import uuid
from collections.abc import AsyncGenerator, AsyncIterator

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pytest_mock import MockerFixture
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from starlette.requests import Request

from app.api.deps import extract_client_ip
from app.core.config import get_settings
from app.core.redis import close_redis, get_redis, get_redis_client
from app.core.security import encrypt_secret
from app.core.ssrf import validate_webhook_url
from app.db.session import engine, get_db
from app.main import app
from app.models import DeliveryAttempt, Endpoint, EventStatus, WebhookEvent
from app.services.delivery_service import (
    MAX_RESPONSE_BODY_BYTES,
    MAX_RESPONSE_BODY_CHARS,
    deliver_event,
)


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
    get_settings.cache_clear()
    await close_redis()


async def test_owasp_security_headers_csp_and_https_hsts(client: AsyncClient) -> None:
    ui_resp = await client.get("/")
    assert ui_resp.status_code == 200
    assert ui_resp.headers["x-content-type-options"] == "nosniff"
    assert ui_resp.headers["x-frame-options"] == "DENY"
    assert ui_resp.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert ui_resp.headers["cross-origin-opener-policy"] == "same-origin"
    assert "camera=()" in ui_resp.headers["permissions-policy"]
    csp = ui_resp.headers["content-security-policy"]
    assert "script-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "'unsafe-inline'" not in csp
    assert "strict-transport-security" not in ui_resp.headers

    # Behind TLS reverse proxy -> HSTS header emitted
    https_resp = await client.get("/", headers={"X-Forwarded-Proto": "https"})
    assert (
        https_resp.headers["strict-transport-security"]
        == "max-age=31536000; includeSubDomains"
    )

    # Swagger /docs skips strict UI CSP so CDN scripts work, while retaining clickjack protection
    docs_resp = await client.get("/docs")
    assert docs_resp.status_code == 200
    assert docs_resp.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" not in docs_resp.headers


@pytest.mark.parametrize(
    "always_bad_url",
    [
        "https://user:pass@merchant.example.com/hook",
        "http://0.0.0.0/hook",
        "https://[::]/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://metadata.goog/computeMetadata/v1",
    ],
)
def test_ssrf_blocks_credentials_unspecified_and_metadata_always(always_bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_webhook_url(always_bad_url)


async def test_ssrf_blocks_dns_rebinding_at_registration_and_delivery(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    mocker: MockerFixture,
) -> None:
    t_resp = await client.post("/api/v1/tenants", json={"name": "SSRF DNS Corp"})
    auth = {"Authorization": f"Bearer {t_resp.json()['api_key']}"}
    ep_resp = await client.post(
        "/api/v1/endpoints",
        headers=auth,
        json={"url": "https://rebind.example.com/webhook"},
    )
    assert ep_resp.status_code == 201
    ep_id = uuid.UUID(ep_resp.json()["id"])

    ing = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers=auth,
        json={"event_type": "ping", "payload": {"ok": True}},
    )
    ev = (
        await db_session.execute(
            select(WebhookEvent)
            .options(selectinload(WebhookEvent.endpoint))
            .where(WebhookEvent.id == uuid.UUID(ing.json()["event_id"]))
        )
    ).scalar_one()

    # Switch to production and simulate DNS resolving to AWS/GCP metadata IP
    monkeypatch.setenv("APP_ENV", "production")
    get_settings.cache_clear()
    mocker.patch(
        "app.core.ssrf.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
    )

    # Registration blocked
    blocked_reg = await client.post(
        "/api/v1/endpoints",
        headers=auth,
        json={"url": "https://evil-rebind.example.com/hook"},
    )
    assert blocked_reg.status_code == 422

    # Delivery-time TOCTOU check also blocks before opening any wire request
    wire_called = False

    def should_not_dial(_request: httpx.Request) -> httpx.Response:
        nonlocal wire_called
        wire_called = True
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(should_not_dial)) as http_client:
        await deliver_event(
            db=db_session,
            http_client=http_client,
            event=ev,
            worker_id="ssrf-w1",
            redis=None,
        )

    assert wire_called is False
    attempt = (
        await db_session.execute(
            select(DeliveryAttempt).where(DeliveryAttempt.event_id == ev.id)
        )
    ).scalar_one()
    assert attempt.http_status_code is None
    assert attempt.error_message is not None
    assert "Blocked by SSRF policy" in attempt.error_message


async def test_delivery_caps_streaming_response_bytes_against_oom(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    t_resp = await client.post("/api/v1/tenants", json={"name": "OOM Guard Corp"})
    auth = {"Authorization": f"Bearer {t_resp.json()['api_key']}"}
    ep_id = (
        await client.post(
            "/api/v1/endpoints",
            headers=auth,
            json={"url": "https://huge-body.example.com/hook"},
        )
    ).json()["id"]
    ing = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers=auth,
        json={"event_type": "oom.test", "payload": {"id": 1}},
    )
    ev = (
        await db_session.execute(
            select(WebhookEvent)
            .options(selectinload(WebhookEvent.endpoint))
            .where(WebhookEvent.id == uuid.UUID(ing.json()["event_id"]))
        )
    ).scalar_one()

    chunks_yielded = 0

    class HugeStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            nonlocal chunks_yielded
            for _ in range(10):
                chunks_yielded += 1
                yield b"A" * 8_192

    def huge_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=HugeStream())

    async with httpx.AsyncClient(transport=httpx.MockTransport(huge_handler)) as http_client:
        status_out = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=ev,
            worker_id="oom-w1",
            redis=None,
        )

    assert status_out == EventStatus.DELIVERED
    # Stop iterating once MAX_RESPONSE_BODY_BYTES (16 KB) is collected — never reads all 80 KB
    assert chunks_yielded <= (MAX_RESPONSE_BODY_BYTES // 8_192) + 1
    attempt = (
        await db_session.execute(
            select(DeliveryAttempt).where(DeliveryAttempt.event_id == ev.id)
        )
    ).scalar_one()
    assert attempt.response_body is not None
    assert len(attempt.response_body) == MAX_RESPONSE_BODY_CHARS


def test_extract_client_ip_uses_rightmost_proxy_hop() -> None:
    scope = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"1.1.1.1, 203.0.113.77")],
        "client": ("10.0.0.5", 54321),
    }
    assert extract_client_ip(Request(scope)) == "203.0.113.77"


async def test_production_abuse_rate_limits_and_redis_fail_open(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    mocker: MockerFixture,
) -> None:
    redis = get_redis_client()
    test_ip = "198.51.100.42"
    tenant_rl_key = f"ratelimit:api:tenants:{test_ip}"
    await redis.delete(tenant_rl_key)

    monkeypatch.setenv("APP_ENV", "production")
    get_settings.cache_clear()
    mocker.patch("app.api.v1.management._TENANT_CREATE_LIMIT_PER_MIN", 2)
    mocker.patch("app.api.v1.dlq._AI_DIAGNOSE_LIMIT_PER_MIN", 2)
    monkeypatch.setenv("GEMINI_API_KEY", "")
    get_settings.cache_clear()

    diag_rl_key: str | None = None
    try:
        headers_ip = {"X-Forwarded-For": f"8.8.8.8, {test_ip}"}
        t1 = await client.post("/api/v1/tenants", json={"name": "RL 1"}, headers=headers_ip)
        assert t1.status_code == 201
        t2 = await client.post("/api/v1/tenants", json={"name": "RL 2"}, headers=headers_ip)
        assert t2.status_code == 201

        # 3rd tenant creation from same IP blocked with 429 + Retry-After
        t3 = await client.post("/api/v1/tenants", json={"name": "RL 3"}, headers=headers_ip)
        assert t3.status_code == 429
        assert int(t3.headers["retry-after"]) >= 1

        # Seed failed event under tenant 1 to test per-tenant Gemini quota rate limit
        tenant_id = uuid.UUID(t1.json()["id"])
        diag_rl_key = f"ratelimit:api:diagnose:{tenant_id}"
        await redis.delete(diag_rl_key)

        ep = Endpoint(
            tenant_id=tenant_id,
            url="https://rl-target.example.com/hook",
            signing_secret_encrypted=encrypt_secret("whsec_rl"),
        )
        db_session.add(ep)
        await db_session.flush()
        failed_ev = WebhookEvent(
            endpoint_id=ep.id,
            correlation_id="corr-rl",
            event_type="billing.failed",
            payload={},
            status=EventStatus.FAILED.value,
            attempt_count=5,
            max_attempts=5,
        )
        db_session.add(failed_ev)
        await db_session.commit()

        auth = {"Authorization": f"Bearer {t1.json()['api_key']}"}
        assert (
            await client.post(f"/api/v1/dlq/{failed_ev.id}/diagnose", headers=auth)
        ).status_code == 200
        assert (
            await client.post(f"/api/v1/dlq/{failed_ev.id}/diagnose", headers=auth)
        ).status_code == 200

        blocked_diag = await client.post(
            f"/api/v1/dlq/{failed_ev.id}/diagnose",
            headers=auth,
        )
        assert blocked_diag.status_code == 429
        assert int(blocked_diag.headers["retry-after"]) >= 1

        # Redis outage fails open for API rate limiter too
        dead_redis = Redis.from_url(
            "redis://127.0.0.1:6399/0",
            decode_responses=True,
            socket_connect_timeout=0.1,
            socket_timeout=0.1,
        )
        app.dependency_overrides[get_redis] = lambda: dead_redis
        try:
            resilient_create = await client.post(
                "/api/v1/tenants",
                json={"name": "RL Redis Down"},
                headers=headers_ip,
            )
            assert resilient_create.status_code == 201
        finally:
            app.dependency_overrides.pop(get_redis, None)
            await dead_redis.aclose()
    finally:
        await redis.delete(tenant_rl_key)
        if diag_rl_key:
            await redis.delete(diag_rl_key)