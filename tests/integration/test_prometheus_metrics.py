import hashlib
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from prometheus_client import REGISTRY
from pytest_mock import MockerFixture
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.metrics import classify_delivery_status
from app.core.providers import compute_raw_hmac_sha256
from app.core.redis import close_redis, get_redis_client
from app.core.security import encrypt_secret
from app.db.session import engine, get_db
from app.main import app
from app.models import DeliveryAttempt, Endpoint, EventStatus, Tenant, WebhookEvent
from app.services.circuit_breaker import circuit_breaker_key
from app.services.delivery_service import deliver_event
from app.services.rate_limiter import rate_limit_key
from app.workers import delivery_worker


def _sample_value(metric_name: str, labels: dict[str, str] | None = None) -> float:
    """Return the current Prometheus sample value, defaulting to 0.0 if unseen."""
    val = REGISTRY.get_sample_value(metric_name, labels or {})
    return float(val) if val is not None else 0.0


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


@pytest.fixture
async def redis_client() -> AsyncGenerator[Redis, None]:
    """Provide a live Redis client and close the pool after each test."""
    client = get_redis_client()
    yield client
    await close_redis()


async def test_prometheus_endpoint_exposes_registered_metrics(client: AsyncClient) -> None:
    resp = await client.get("/metrics/prometheus")

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain")
    body = resp.text
    for metric_prefix in (
        "hookshot_events_ingested",
        "hookshot_deliveries",
        "hookshot_delivery_duration_seconds",
        "hookshot_in_flight_deliveries",
        "hookshot_circuit_trips",
        "hookshot_ai_diagnoses",
    ):
        assert metric_prefix in body


@pytest.mark.parametrize(
    ("status_code", "error_message", "expected"),
    [
        (200, None, "2xx"),
        (204, None, "2xx"),
        (429, None, "429"),
        (404, None, "4xx"),
        (503, None, "5xx"),
        (302, None, "other"),
        (None, "SSRF blocked private target", "ssrf"),
        (None, "Request timed out after 5000 ms", "timeout"),
        (None, "Connection reset by peer", "network"),
        (None, None, "unknown"),
    ],
)
def test_classify_delivery_status_covers_all_buckets(
    status_code: int | None,
    error_message: str | None,
    expected: str,
) -> None:
    assert (
        classify_delivery_status(http_status_code=status_code, error_message=error_message)
        == expected
    )


async def test_ingest_metrics_bound_source_label_and_track_outcomes(
    client: AsyncClient,
) -> None:
    t_resp = await client.post("/api/v1/tenants", json={"name": "Metrics Ingest Tenant"})
    assert t_resp.status_code == 201
    api_key = t_resp.json()["api_key"]

    ep_resp = await client.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {api_key}"},
        json={
            "url": "https://receiver.example.com/metrics-ingest",
            "subscribed_events": ["order.*", "github.*"],
        },
    )
    assert ep_resp.status_code == 201
    ep_id = ep_resp.json()["id"]
    ep_secret = ep_resp.json()["signing_secret"]

    native_queued_before = _sample_value(
        "hookshot_events_ingested_total",
        {"source": "native", "outcome": "queued"},
    )
    native_dedup_before = _sample_value(
        "hookshot_events_ingested_total",
        {"source": "native", "outcome": "deduplicated"},
    )
    native_filtered_before = _sample_value(
        "hookshot_events_ingested_total",
        {"source": "native", "outcome": "filtered"},
    )
    github_queued_before = _sample_value(
        "hookshot_events_ingested_total",
        {"source": "github", "outcome": "queued"},
    )

    spoofed_headers = {
        "Authorization": f"Bearer {api_key}",
        "Idempotency-Key": f"prom-idem-{uuid.uuid4()}",
    }
    queued_resp = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers=spoofed_headers,
        json={
            "event_type": "order.created",
            "payload": {"order_id": 101},
            "headers": {"X-Webhook-Provider": "evil-unbounded-label-999"},
        },
    )
    assert queued_resp.status_code == 202
    assert queued_resp.json()["deduplicated"] is False

    dedup_resp = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers=spoofed_headers,
        json={
            "event_type": "order.created",
            "payload": {"order_id": 101},
            "headers": {"X-Webhook-Provider": "evil-unbounded-label-999"},
        },
    )
    assert dedup_resp.status_code == 202
    assert dedup_resp.json()["deduplicated"] is True

    filtered_resp = await client.post(
        f"/api/v1/ingest/{ep_id}",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"event_type": "payment.failed", "payload": {"id": 1}},
    )
    assert filtered_resp.status_code == 202
    assert filtered_resp.json()["filtered"] is True

    raw_github_body = b'{"action":"opened","number":7}'
    github_sig = "sha256=" + compute_raw_hmac_sha256(ep_secret, raw_github_body)
    github_resp = await client.post(
        f"/api/v1/ingest/github/{ep_id}",
        headers={
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": f"gh-{uuid.uuid4()}",
            "X-Hub-Signature-256": github_sig,
            "Content-Type": "application/json",
        },
        content=raw_github_body,
    )
    assert github_resp.status_code == 202

    assert (
        _sample_value(
            "hookshot_events_ingested_total",
            {"source": "native", "outcome": "queued"},
        )
        == native_queued_before + 1.0
    )
    assert (
        _sample_value(
            "hookshot_events_ingested_total",
            {"source": "native", "outcome": "deduplicated"},
        )
        == native_dedup_before + 1.0
    )
    assert (
        _sample_value(
            "hookshot_events_ingested_total",
            {"source": "native", "outcome": "filtered"},
        )
        == native_filtered_before + 1.0
    )
    assert (
        _sample_value(
            "hookshot_events_ingested_total",
            {"source": "github", "outcome": "queued"},
        )
        == github_queued_before + 1.0
    )

    scrape_resp = await client.get("/metrics/prometheus")
    assert "evil-unbounded-label-999" not in scrape_resp.text


async def test_delivery_and_circuit_trip_metrics_increment(
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    suffix = uuid.uuid4().hex[:8]
    tenant = Tenant(
        name=f"Metrics Delivery {suffix}",
        api_key_hash=hashlib.sha256(f"md-{suffix}".encode()).hexdigest(),
        api_key_prefix=f"hk_{suffix}"[:16],
    )
    db_session.add(tenant)
    await db_session.flush()

    endpoint = Endpoint(
        tenant_id=tenant.id,
        url=f"https://receiver.example.com/metrics/{suffix}",
        signing_secret_encrypted=encrypt_secret(f"whsec_m_{suffix}"),
        rate_limit_per_sec=100,
        timeout_ms=2500,
    )
    db_session.add(endpoint)
    await db_session.flush()

    events: list[WebhookEvent] = []
    for idx in range(7):
        ev = WebhookEvent(
            endpoint_id=endpoint.id,
            correlation_id=f"corr-m-{suffix}-{idx}",
            event_type="invoice.paid",
            payload={"idx": idx},
            status=EventStatus.PROCESSING.value,
            locked_at=datetime.now(UTC),
        )
        ev.endpoint = endpoint
        db_session.add(ev)
        events.append(ev)
    await db_session.flush()

    delivered_before = _sample_value(
        "hookshot_deliveries_total",
        {"outcome": "delivered", "status_class": "2xx"},
    )
    retrying_5xx_before = _sample_value(
        "hookshot_deliveries_total",
        {"outcome": "retrying", "status_class": "5xx"},
    )
    deferred_open_before = _sample_value(
        "hookshot_deliveries_total",
        {"outcome": "deferred", "status_class": "circuit_open"},
    )
    duration_count_before = _sample_value("hookshot_delivery_duration_seconds_count")
    trips_before = _sample_value("hookshot_circuit_trips_total")

    try:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200))
        ) as ok_client:
            outcome = await deliver_event(
                db=db_session,
                http_client=ok_client,
                event=events[0],
                worker_id="w-metrics",
                redis=redis_client,
            )
            assert outcome == EventStatus.DELIVERED

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _req: httpx.Response(500, text="boom"))
        ) as fail_client:
            for ev in events[1:6]:
                res = await deliver_event(
                    db=db_session,
                    http_client=fail_client,
                    event=ev,
                    worker_id="w-metrics",
                    redis=redis_client,
                )
                assert res == EventStatus.RETRYING

            deferred_res = await deliver_event(
                db=db_session,
                http_client=fail_client,
                event=events[6],
                worker_id="w-metrics",
                redis=redis_client,
            )
            assert deferred_res == EventStatus.RETRYING

        assert (
            _sample_value(
                "hookshot_deliveries_total",
                {"outcome": "delivered", "status_class": "2xx"},
            )
            == delivered_before + 1.0
        )
        assert (
            _sample_value(
                "hookshot_deliveries_total",
                {"outcome": "retrying", "status_class": "5xx"},
            )
            == retrying_5xx_before + 5.0
        )
        assert (
            _sample_value(
                "hookshot_deliveries_total",
                {"outcome": "deferred", "status_class": "circuit_open"},
            )
            == deferred_open_before + 1.0
        )
        assert _sample_value("hookshot_delivery_duration_seconds_count") >= (
            duration_count_before + 6.0
        )
        assert _sample_value("hookshot_circuit_trips_total") == trips_before + 1.0
        assert _sample_value("hookshot_in_flight_deliveries") == 0.0
    finally:
        await redis_client.delete(rate_limit_key(endpoint.id), circuit_breaker_key(endpoint.id))


async def test_ai_triage_fallback_increments_metric(
    client: AsyncClient,
    db_session: AsyncSession,
    mocker: MockerFixture,
) -> None:
    t_resp = await client.post("/api/v1/tenants", json={"name": "Metrics AI Tenant"})
    assert t_resp.status_code == 201
    api_key = t_resp.json()["api_key"]

    ep_resp = await client.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"url": "https://receiver.example.com/metrics-ai"},
    )
    assert ep_resp.status_code == 201
    ep_id = uuid.UUID(ep_resp.json()["id"])

    failed_event = WebhookEvent(
        endpoint_id=ep_id,
        correlation_id=f"corr-ai-{uuid.uuid4()}",
        event_type="charge.failed",
        payload={"amount": 100},
        status=EventStatus.FAILED.value,
        attempt_count=5,
        max_attempts=5,
    )
    db_session.add(failed_event)
    await db_session.flush()

    attempt = DeliveryAttempt(
        event_id=failed_event.id,
        attempt_number=1,
        http_status_code=503,
        error_message="Upstream unavailable",
        latency_ms=120,
        worker_id="w-ai",
    )
    db_session.add(attempt)
    await db_session.flush()

    fallback_settings = get_settings().model_copy(update={"GEMINI_API_KEY": ""})
    mocker.patch("app.services.ai_triage_service.get_settings", return_value=fallback_settings)

    fallback_before = _sample_value("hookshot_ai_diagnoses_total", {"mode": "fallback"})
    resp = await client.post(
        f"/api/v1/dlq/{failed_event.id}/diagnose",
        headers={"Authorization": f"Bearer {api_key}"},
    )
    assert resp.status_code == 200
    assert _sample_value("hookshot_ai_diagnoses_total", {"mode": "fallback"}) == (
        fallback_before + 1.0
    )


def test_worker_main_starts_prometheus_http_server_only_when_configured(
    monkeypatch: pytest.MonkeyPatch,
    mocker: MockerFixture,
) -> None:
    start_spy = mocker.patch("app.workers.delivery_worker.start_http_server")
    mocker.patch(
        "app.workers.delivery_worker.asyncio.run",
        side_effect=lambda coro: coro.close(),
    )

    monkeypatch.delenv("WORKER_METRICS_PORT", raising=False)
    delivery_worker.main()
    start_spy.assert_not_called()

    monkeypatch.setenv("WORKER_METRICS_PORT", "9199")
    delivery_worker.main()
    start_spy.assert_called_once_with(9199)
