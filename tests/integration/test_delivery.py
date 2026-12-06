import hashlib
import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import encrypt_secret
from app.core.signing import SIGNATURE_HEADER, verify_webhook_signature
from app.db.session import engine
from app.models import DeliveryAttempt, Endpoint, EventStatus, Tenant, WebhookEvent
from app.services.delivery_service import (
    MAX_RESPONSE_BODY_CHARS,
    _truncate,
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


async def _seed_processing_event(
    db: AsyncSession,
    *,
    suffix: str,
    is_active: bool = True,
    attempt_count: int = 0,
    max_attempts: int = 3,
) -> WebhookEvent:
    tenant = Tenant(
        name=f"Delivery Tenant {suffix}",
        api_key_hash=hashlib.sha256(f"del-{suffix}".encode()).hexdigest(),
        api_key_prefix=f"hk_{suffix}"[:16],
    )
    db.add(tenant)
    await db.flush()

    endpoint = Endpoint(
        tenant_id=tenant.id,
        url=f"https://receiver.example.com/hook/{suffix}",
        signing_secret_encrypted=encrypt_secret(f"whsec_test_{suffix}"),
        timeout_ms=2500,
        is_active=is_active,
    )
    db.add(endpoint)
    await db.flush()

    event = WebhookEvent(
        endpoint_id=endpoint.id,
        correlation_id=f"corr-{suffix}",
        event_type="payment.captured",
        payload={"z_key": 2, "a_key": 1},
        headers={"X-Source": "checkout"},
        status=EventStatus.PROCESSING.value,
        attempt_count=attempt_count,
        max_attempts=max_attempts,
        locked_at=datetime.now(UTC),
    )
    db.add(event)
    await db.flush()
    event.endpoint = endpoint
    return event


def test_truncate_handles_none_empty_short_and_long_strings() -> None:
    assert _truncate(None, 10) is None
    assert _truncate("", 10) is None
    assert _truncate("hello", 10) == "hello"
    assert _truncate("abcdefghij", 4) == "abcd"


async def test_deliver_event_raises_when_endpoint_not_loaded(
    db_session: AsyncSession,
) -> None:
    orphan = WebhookEvent(
        endpoint_id=None,  # type: ignore[arg-type]
        correlation_id="corr-orphan",
        event_type="ping",
        payload={"ok": True},
    )
    orphan.endpoint = None  # type: ignore[assignment]

    async with httpx.AsyncClient() as http_client:
        with pytest.raises(ValueError, match="must be loaded"):
            await deliver_event(
                db=db_session,
                http_client=http_client,
                event=orphan,
                worker_id="worker-1",
            )


@pytest.mark.parametrize("status_code", [200, 204])
async def test_deliver_event_2xx_marks_delivered_and_sends_canonical_request(
    db_session: AsyncSession,
    status_code: int,
) -> None:
    event = await _seed_processing_event(db_session, suffix=f"ok{status_code}")
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(status_code, text='{"received":true}' if status_code == 200 else "")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        outcome = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=event,
            worker_id="worker-alpha",
        )

    assert outcome == EventStatus.DELIVERED
    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.method == "POST"
    assert str(req.url) == event.endpoint.url
    assert req.content == json.dumps({"a_key": 1, "z_key": 2}, separators=(",", ":")).encode()
    assert req.headers["x-correlation-id"] == event.correlation_id
    assert req.headers["x-hookshot-event-id"] == str(event.id)
    assert req.headers["x-hookshot-event-type"] == "payment.captured"
    assert req.headers["x-hookshot-delivery-attempt"] == "1"
    assert req.headers["x-source"] == "checkout"
    assert verify_webhook_signature(
        secret=f"whsec_test_ok{status_code}",
        body=req.content,
        signature_header=req.headers[SIGNATURE_HEADER],
    )

    await db_session.refresh(event)
    assert event.status == EventStatus.DELIVERED.value
    assert event.attempt_count == 1
    assert event.locked_at is None

    attempt = (
        await db_session.execute(
            select(DeliveryAttempt).where(DeliveryAttempt.event_id == event.id)
        )
    ).scalar_one()
    assert attempt.attempt_number == 1
    assert attempt.http_status_code == status_code
    assert attempt.error_message is None
    assert attempt.worker_id == "worker-alpha"
    assert attempt.latency_ms >= 0


async def test_deliver_event_retries_then_exhausts_to_failed_dlq(
    db_session: AsyncSession,
) -> None:
    event = await _seed_processing_event(db_session, suffix="dlq", max_attempts=2)
    responses = iter([
        httpx.Response(503, text="upstream busy"),
        httpx.Response(500, text="internal crash"),
    ])

    def handler(_request: httpx.Request) -> httpx.Response:
        return next(responses)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        outcome_1 = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=event,
            worker_id="worker-1",
        )
        await db_session.refresh(
            event,
            attribute_names=["status", "attempt_count", "locked_at"],
        )
        assert outcome_1 == EventStatus.RETRYING
        assert event.status == EventStatus.RETRYING.value
        assert event.attempt_count == 1
        assert event.locked_at is None

        event.status = EventStatus.PROCESSING.value
        event.locked_at = datetime.now(UTC)
        await db_session.flush()

        outcome_2 = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=event,
            worker_id="worker-2",
        )
        await db_session.refresh(event)
        assert outcome_2 == EventStatus.FAILED
        assert event.status == EventStatus.FAILED.value
        assert event.attempt_count == 2
        assert event.locked_at is None

    attempts = (
        await db_session.execute(
            select(DeliveryAttempt)
            .where(DeliveryAttempt.event_id == event.id)
            .order_by(DeliveryAttempt.attempt_number.asc())
        )
    ).scalars().all()
    assert len(attempts) == 2
    assert attempts[0].http_status_code == 503
    assert attempts[0].response_body == "upstream busy"
    assert attempts[0].error_message == "Destination returned HTTP 503"
    assert attempts[1].http_status_code == 500


async def test_deliver_event_does_not_follow_redirects(
    db_session: AsyncSession,
) -> None:
    event = await _seed_processing_event(db_session, suffix="redir")
    call_count = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        outcome = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=event,
            worker_id="worker-1",
        )

    assert call_count == 1
    assert outcome == EventStatus.RETRYING
    attempt = (
        await db_session.execute(
            select(DeliveryAttempt).where(DeliveryAttempt.event_id == event.id)
        )
    ).scalar_one()
    assert attempt.http_status_code == 302


@pytest.mark.parametrize(
    ("exc_factory", "expected_prefix"),
    [
        (lambda req: httpx.ReadTimeout("timed out", request=req), "Request timed out"),
        (lambda req: httpx.ConnectError("refused", request=req), "HTTP transport error"),
    ],
)
async def test_deliver_event_records_timeouts_and_transport_errors(
    db_session: AsyncSession,
    exc_factory: object,
    expected_prefix: str,
) -> None:
    event = await _seed_processing_event(db_session, suffix="neterr")

    def handler(request: httpx.Request) -> httpx.Response:
        raise exc_factory(request)  # type: ignore[operator]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        outcome = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=event,
            worker_id="worker-net",
        )

    assert outcome == EventStatus.RETRYING
    attempt = (
        await db_session.execute(
            select(DeliveryAttempt).where(DeliveryAttempt.event_id == event.id)
        )
    ).scalar_one()
    assert attempt.http_status_code is None
    assert attempt.response_body is None
    assert attempt.error_message is not None
    assert attempt.error_message.startswith(expected_prefix)


async def test_deliver_event_truncates_oversized_response_body(
    db_session: AsyncSession,
) -> None:
    event = await _seed_processing_event(db_session, suffix="big")

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="X" * 5000)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        outcome = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=event,
            worker_id="worker-1",
        )

    assert outcome == EventStatus.RETRYING
    attempt = (
        await db_session.execute(
            select(DeliveryAttempt).where(DeliveryAttempt.event_id == event.id)
        )
    ).scalar_one()
    assert attempt.response_body is not None
    assert len(attempt.response_body) == MAX_RESPONSE_BODY_CHARS


async def test_deliver_event_skips_http_when_endpoint_paused_mid_flight(
    db_session: AsyncSession,
) -> None:
    event = await _seed_processing_event(db_session, suffix="paused", is_active=False)
    called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        outcome = await deliver_event(
            db=db_session,
            http_client=http_client,
            event=event,
            worker_id="worker-1",
        )

    assert called is False
    assert outcome == EventStatus.RETRYING

    await db_session.refresh(event)
    assert event.status == EventStatus.RETRYING.value
    assert event.attempt_count == 0
    assert event.locked_at is None

    attempts = (
        await db_session.execute(
            select(DeliveryAttempt).where(DeliveryAttempt.event_id == event.id)
        )
    ).scalars().all()
    assert attempts == []