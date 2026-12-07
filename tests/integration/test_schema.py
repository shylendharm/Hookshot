import hashlib
from collections.abc import AsyncGenerator

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError, InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import engine
from app.models import (
    AIDiagnosis,
    DeliveryAttempt,
    Endpoint,
    EventStatus,
    FailureCategory,
    ReplaySafety,
    Tenant,
    WebhookEvent,
)


@pytest.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide an isolated async DB session rolled back after every test."""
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


async def _create_tenant_and_endpoint(
    db: AsyncSession,
    *,
    suffix: str = "a",
) -> tuple[Tenant, Endpoint]:
    tenant = Tenant(
        name=f"Acme-{suffix}",
        api_key_hash=hashlib.sha256(suffix.encode("utf-8")).hexdigest(),
        api_key_prefix=f"hk_test_{suffix}"[:16],
    )
    db.add(tenant)
    await db.flush()

    endpoint = Endpoint(
        tenant_id=tenant.id,
        url=f"https://example.com/webhooks/{suffix}",
        signing_secret_encrypted="encrypted-secret-placeholder",
    )
    db.add(endpoint)
    await db.flush()
    return tenant, endpoint


async def test_all_tables_and_partial_indexes_exist(db_session: AsyncSession) -> None:
    tables_result = await db_session.execute(
        text(
            "SELECT tablename FROM pg_tables "
            "WHERE schemaname = 'public' ORDER BY tablename"
        )
    )
    tables = set(tables_result.scalars().all())
    assert {
        "ai_diagnoses",
        "alembic_version",
        "delivery_attempts",
        "endpoints",
        "tenants",
        "webhook_events",
    }.issubset(tables)

    indexes_result = await db_session.execute(
        text(
            "SELECT indexname, indexdef FROM pg_indexes "
            "WHERE tablename = 'webhook_events'"
        )
    )
    index_defs = {row.indexname: row.indexdef for row in indexes_result}

    assert "ix_webhook_events_ready_queue" in index_defs
    assert "WHERE" in index_defs["ix_webhook_events_ready_queue"]
    assert "ix_webhook_events_fifo_inflight" in index_defs
    assert "WHERE" in index_defs["ix_webhook_events_fifo_inflight"]


async def test_idempotency_uniqueness_is_scoped_per_endpoint(
    db_session: AsyncSession,
) -> None:
    _, endpoint_a = await _create_tenant_and_endpoint(db_session, suffix="a")
    _, endpoint_b = await _create_tenant_and_endpoint(db_session, suffix="b")

    event_1 = WebhookEvent(
        endpoint_id=endpoint_a.id,
        idempotency_key="order_101",
        correlation_id="corr-1",
        event_type="order.paid",
        payload={"order_id": 101},
    )
    event_other_endpoint = WebhookEvent(
        endpoint_id=endpoint_b.id,
        idempotency_key="order_101",
        correlation_id="corr-2",
        event_type="order.paid",
        payload={"order_id": 101},
    )
    db_session.add_all([event_1, event_other_endpoint])
    await db_session.flush()

    duplicate_same_endpoint = WebhookEvent(
        endpoint_id=endpoint_a.id,
        idempotency_key="order_101",
        correlation_id="corr-3",
        event_type="order.paid",
        payload={"order_id": 101},
    )
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(duplicate_same_endpoint)
            await db_session.flush()


async def test_multiple_null_idempotency_keys_allowed(
    db_session: AsyncSession,
) -> None:
    _, endpoint = await _create_tenant_and_endpoint(db_session, suffix="c")

    e1 = WebhookEvent(
        endpoint_id=endpoint.id,
        idempotency_key=None,
        correlation_id="corr-n1",
        event_type="ping",
        payload={"n": 1},
    )
    e2 = WebhookEvent(
        endpoint_id=endpoint.id,
        idempotency_key=None,
        correlation_id="corr-n2",
        event_type="ping",
        payload={"n": 2},
    )
    db_session.add_all([e1, e2])
    await db_session.flush()

    assert e2.sequence_id > e1.sequence_id


async def test_check_constraints_reject_invalid_values(
    db_session: AsyncSession,
) -> None:
    tenant, endpoint = await _create_tenant_and_endpoint(db_session, suffix="d")

    bad_endpoint = Endpoint(
        tenant_id=tenant.id,
        url="https://example.com/bad",
        signing_secret_encrypted="secret",
        rate_limit_per_sec=0,
    )
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(bad_endpoint)
            await db_session.flush()

    bad_status_event = WebhookEvent(
        endpoint_id=endpoint.id,
        correlation_id="corr-bad",
        event_type="order.paid",
        payload={"ok": False},
        status="BOGUS_STATUS",
    )
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(bad_status_event)
            await db_session.flush()

    valid_event = WebhookEvent(
        endpoint_id=endpoint.id,
        correlation_id="corr-ok",
        event_type="order.paid",
        payload={"ok": True},
        status=EventStatus.PENDING.value,
    )
    db_session.add(valid_event)
    await db_session.flush()

    bad_attempt = DeliveryAttempt(
        event_id=valid_event.id,
        attempt_number=1,
        http_status_code=999,
        latency_ms=12,
        worker_id="worker-1",
    )
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(bad_attempt)
            await db_session.flush()


async def test_on_delete_restrict_blocks_deleting_tenant_with_endpoints(
    db_session: AsyncSession,
) -> None:
    tenant, _ = await _create_tenant_and_endpoint(db_session, suffix="e")

    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            await db_session.execute(delete(Tenant).where(Tenant.id == tenant.id))
            await db_session.flush()

@pytest.mark.parametrize("bad_timeout", [99, 30001])
async def test_endpoint_timeout_ms_rejects_out_of_bounds(
    db_session: AsyncSession,
    bad_timeout: int,
) -> None:
    tenant, _ = await _create_tenant_and_endpoint(db_session, suffix="t1")

    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                Endpoint(
                    tenant_id=tenant.id,
                    url="https://example.com/bounds",
                    signing_secret_encrypted="secret",
                    timeout_ms=bad_timeout,
                )
            )
            await db_session.flush()

@pytest.mark.parametrize("valid_timeout", [100, 30000])
async def test_endpoint_timeout_ms_accepts_exact_boundaries(
    db_session: AsyncSession,
    valid_timeout: int,
) -> None:
    tenant, _ = await _create_tenant_and_endpoint(db_session, suffix=f"t{valid_timeout}")

    endpoint = Endpoint(
        tenant_id=tenant.id,
        url="https://example.com/bounds-ok",
        signing_secret_encrypted="secret",
        timeout_ms=valid_timeout,
    )
    db_session.add(endpoint)
    await db_session.flush()
    assert endpoint.timeout_ms == valid_timeout

async def test_delivery_attempt_uniqueness_and_negative_latency(
    db_session: AsyncSession,
) -> None:
    _, endpoint = await _create_tenant_and_endpoint(db_session, suffix="da")
    event = WebhookEvent(
        endpoint_id=endpoint.id,
        correlation_id="corr-da",
        event_type="invoice.paid",
        payload={"id": 1},
    )
    db_session.add(event)
    await db_session.flush()

    db_session.add(
        DeliveryAttempt(
            event_id=event.id,
            attempt_number=1,
            http_status_code=503,
            latency_ms=120,
            worker_id="worker-1",
        )
    )
    await db_session.flush()

    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                DeliveryAttempt(
                    event_id=event.id,
                    attempt_number=1,
                    http_status_code=200,
                    latency_ms=40,
                    worker_id="worker-2",
                )
            )
            await db_session.flush()

    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                DeliveryAttempt(
                    event_id=event.id,
                    attempt_number=2,
                    http_status_code=None,
                    latency_ms=-1,
                    worker_id="worker-1",
                )
            )
            await db_session.flush()

async def test_on_delete_restrict_blocks_deleting_endpoints_and_events(
    db_session: AsyncSession,
) -> None:
    _, endpoint = await _create_tenant_and_endpoint(db_session, suffix="res")
    event = WebhookEvent(
        endpoint_id=endpoint.id,
        correlation_id="corr-res",
        event_type="order.created",
        payload={"id": 9},
    )
    db_session.add(event)
    await db_session.flush()

    attempt = DeliveryAttempt(
        event_id=event.id,
        attempt_number=1,
        http_status_code=200,
        latency_ms=35,
        worker_id="worker-1",
    )
    db_session.add(attempt)
    await db_session.flush()

    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            await db_session.execute(delete(Endpoint).where(Endpoint.id == endpoint.id))
            await db_session.flush()

    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            await db_session.execute(delete(WebhookEvent).where(WebhookEvent.id == event.id))
            await db_session.flush()

async def test_lazy_raise_blocks_unloaded_relationship_access(
    db_session: AsyncSession,
) -> None:
    tenant, _ = await _create_tenant_and_endpoint(db_session, suffix="lazy")
    tenant_id = tenant.id
    db_session.expunge_all()

    fetched = (
        await db_session.execute(select(Tenant).where(Tenant.id == tenant_id))
    ).scalar_one()

    with pytest.raises(InvalidRequestError):
        _ = fetched.endpoints

async def test_ai_diagnoses_constraints_and_one_to_one_uniqueness(
    db_session: AsyncSession,
) -> None:
    _, endpoint = await _create_tenant_and_endpoint(db_session, suffix="ai")
    event = WebhookEvent(
        endpoint_id=endpoint.id,
        correlation_id="corr-ai-1",
        event_type="payment.failed",
        payload={"amount": 100},
        status=EventStatus.FAILED.value,
    )
    db_session.add(event)
    await db_session.flush()

    diag = AIDiagnosis(
        event_id=event.id,
        failure_category=FailureCategory.DESTINATION_UNAVAILABLE.value,
        replay_safety=ReplaySafety.SAFE_TO_REPLAY.value,
        root_cause="Receiver returned 503",
        suggested_fix="Wait for server recovery and replay",
        model_name="gemini-2.5-flash",
    )
    db_session.add(diag)
    await db_session.flush()

    # Second diagnosis for the same event violates 1:1 uniqueness
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                AIDiagnosis(
                    event_id=event.id,
                    failure_category=FailureCategory.UNKNOWN.value,
                    replay_safety=ReplaySafety.DO_NOT_REPLAY.value,
                    root_cause="Duplicate",
                    suggested_fix="None",
                    model_name="gemini-2.5-flash",
                )
            )
            await db_session.flush()

    # Invalid category and replay_safety rejected by CHECK constraints
    ev2 = WebhookEvent(
        endpoint_id=endpoint.id,
        correlation_id="corr-ai-2",
        event_type="payment.failed",
        payload={"amount": 200},
        status=EventStatus.FAILED.value,
    )
    db_session.add(ev2)
    await db_session.flush()

    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                AIDiagnosis(
                    event_id=ev2.id,
                    failure_category="BAD_CATEGORY",
                    replay_safety=ReplaySafety.SAFE_TO_REPLAY.value,
                    root_cause="x",
                    suggested_fix="y",
                    model_name="gemini-2.5-flash",
                )
            )
            await db_session.flush()

    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                AIDiagnosis(
                    event_id=ev2.id,
                    failure_category=FailureCategory.UNKNOWN.value,
                    replay_safety="BAD_SAFETY",
                    root_cause="x",
                    suggested_fix="y",
                    model_name="gemini-2.5-flash",
                )
            )
            await db_session.flush()

    # ON DELETE RESTRICT blocks deleting event when ai_diagnosis exists
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            await db_session.execute(delete(WebhookEvent).where(WebhookEvent.id == event.id))
            await db_session.flush()