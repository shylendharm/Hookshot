import asyncio
import hashlib
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import AsyncSessionLocal, engine
from app.models import Endpoint, EventStatus, Tenant, WebhookEvent
from app.services.queue_service import (
    claim_ready_events,
    reclaim_stale_processing_events,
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


async def _seed_endpoint(
    db: AsyncSession,
    *,
    suffix: str = "q1",
    is_active: bool = True,
) -> tuple[Tenant, Endpoint]:
    tenant = Tenant(
        name=f"Queue Tenant {suffix}",
        api_key_hash=hashlib.sha256(f"key-{suffix}".encode()).hexdigest(),
        api_key_prefix=f"hk_{suffix}"[:16],
    )
    db.add(tenant)
    await db.flush()

    endpoint = Endpoint(
        tenant_id=tenant.id,
        url=f"https://example.com/hook/{suffix}",
        signing_secret_encrypted="encrypted-secret",
        is_active=is_active,
    )
    db.add(endpoint)
    await db.flush()
    return tenant, endpoint


async def _add_event(
    db: AsyncSession,
    endpoint: Endpoint,
    *,
    corr: str,
    ordering_key: str | None = None,
    status: str = EventStatus.PENDING.value,
    next_retry_at: datetime | None = None,
    locked_at: datetime | None = None,
    attempt_count: int = 0,
    max_attempts: int = 5,
) -> WebhookEvent:
    extra_fields: dict[str, object] = {}
    if next_retry_at is not None:
        extra_fields["next_retry_at"] = next_retry_at

    event = WebhookEvent(
        endpoint_id=endpoint.id,
        correlation_id=corr,
        ordering_key=ordering_key,
        event_type="order.updated",
        payload={"corr": corr},
        status=status,
        locked_at=locked_at,
        attempt_count=attempt_count,
        max_attempts=max_attempts,
        **extra_fields,
    )
    db.add(event)
    await db.flush()
    return event


async def test_claim_and_reclaim_reject_non_positive_inputs(
    db_session: AsyncSession,
) -> None:
    with pytest.raises(ValueError, match="batch_size"):
        await claim_ready_events(db_session, batch_size=0)
    with pytest.raises(ValueError, match="lease_seconds"):
        await reclaim_stale_processing_events(db_session, lease_seconds=0)


async def test_claim_respects_per_key_fifo_without_blocking_other_keys(
    db_session: AsyncSession,
) -> None:
    _, ep_1 = await _seed_endpoint(db_session, suffix="fifo1")
    _, ep_2 = await _seed_endpoint(db_session, suffix="fifo2")

    e1 = await _add_event(db_session, ep_1, corr="c1", ordering_key="ord_123")
    e2 = await _add_event(db_session, ep_1, corr="c2", ordering_key="ord_123")
    e3 = await _add_event(db_session, ep_1, corr="c3", ordering_key="ord_456")
    e4 = await _add_event(db_session, ep_1, corr="c4", ordering_key=None)
    e5 = await _add_event(db_session, ep_2, corr="c5", ordering_key="ord_123")

    first_batch = await claim_ready_events(db_session, batch_size=10)
    first_ids = {e.id for e in first_batch}
    assert first_ids == {e1.id, e3.id, e4.id, e5.id}
    assert all(e.endpoint.url.startswith("https://") for e in first_batch)
    assert e2.id not in first_ids

    # While e1 is PROCESSING, e2 must remain unclaimed
    second_batch = await claim_ready_events(db_session, batch_size=10)
    assert second_batch == []

    # Even if e1 enters RETRYING with a future backoff, e2 must still wait
    e1.status = EventStatus.RETRYING.value
    e1.next_retry_at = datetime.now(UTC) + timedelta(seconds=30)
    e1.locked_at = None
    await db_session.commit()
    assert await claim_ready_events(db_session, batch_size=10) == []

    # Once e1 finishes (DELIVERED), e2 is unblocked immediately
    e1.status = EventStatus.DELIVERED.value
    await db_session.commit()

    third_batch = await claim_ready_events(db_session, batch_size=10)
    assert [e.id for e in third_batch] == [e2.id]


async def test_claim_skips_future_retries_and_paused_endpoints(
    db_session: AsyncSession,
) -> None:
    _, active_ep = await _seed_endpoint(db_session, suffix="act", is_active=True)
    _, paused_ep = await _seed_endpoint(db_session, suffix="pau", is_active=False)

    due_event = await _add_event(db_session, active_ep, corr="due")
    await _add_event(
        db_session,
        active_ep,
        corr="future",
        status=EventStatus.RETRYING.value,
        next_retry_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    paused_event = await _add_event(db_session, paused_ep, corr="paused")

    claimed = await claim_ready_events(db_session, batch_size=10)
    assert [e.id for e in claimed] == [due_event.id]

    # Unpausing endpoint allows paused_event to be claimed
    paused_ep.is_active = True
    await db_session.commit()

    claimed_after_resume = await claim_ready_events(db_session, batch_size=10)
    assert [e.id for e in claimed_after_resume] == [paused_event.id]


async def test_reclaim_stale_processing_events_handles_retrying_and_failed(
    db_session: AsyncSession,
) -> None:
    _, ep = await _seed_endpoint(db_session, suffix="reap")
    old_lock = datetime.now(UTC) - timedelta(seconds=120)
    fresh_lock = datetime.now(UTC) - timedelta(seconds=10)

    stale_retryable = await _add_event(
        db_session,
        ep,
        corr="stale-retry",
        status=EventStatus.PROCESSING.value,
        locked_at=old_lock,
        attempt_count=2,
        max_attempts=5,
    )
    stale_exhausted = await _add_event(
        db_session,
        ep,
        corr="stale-fail",
        status=EventStatus.PROCESSING.value,
        locked_at=old_lock,
        attempt_count=5,
        max_attempts=5,
    )
    fresh_inflight = await _add_event(
        db_session,
        ep,
        corr="fresh",
        status=EventStatus.PROCESSING.value,
        locked_at=fresh_lock,
        attempt_count=1,
        max_attempts=5,
    )
    await db_session.commit()

    reclaimed_count = await reclaim_stale_processing_events(db_session, lease_seconds=60)
    assert reclaimed_count == 2

    await db_session.refresh(stale_retryable)
    await db_session.refresh(stale_exhausted)
    await db_session.refresh(fresh_inflight)

    assert stale_retryable.status == EventStatus.RETRYING.value
    assert stale_retryable.locked_at is None
    assert stale_exhausted.status == EventStatus.FAILED.value
    assert stale_exhausted.locked_at is None
    assert fresh_inflight.status == EventStatus.PROCESSING.value
    assert fresh_inflight.locked_at is not None


async def test_skip_locked_skips_row_locked_by_another_worker() -> None:
    """Verify SKIP LOCKED skips locked rows and concurrent workers claim disjoint batches."""
    tenant_id = None
    ep_id = None

    try:
        async with AsyncSessionLocal() as setup_db:
            tenant, ep = await _seed_endpoint(setup_db, suffix="skiplock")
            tenant_id, ep_id = tenant.id, ep.id
            e1 = await _add_event(setup_db, ep, corr="sl-1")
            e2 = await _add_event(setup_db, ep, corr="sl-2")
            e1_id, e2_id = e1.id, e2.id
            await setup_db.commit()

        # Worker 1 holds a row lock on e1 without committing yet
        async with AsyncSessionLocal() as lock_session:
            await lock_session.execute(
                select(WebhookEvent.id).where(WebhookEvent.id == e1_id).with_for_update()
            )
            async with AsyncSessionLocal() as worker2_db:
                claimed_by_w2 = await claim_ready_events(worker2_db, batch_size=10)
                assert [e.id for e in claimed_by_w2] == [e2_id]
            await lock_session.commit()

        # Mark e1 DELIVERED so Part 2 starts with a clean 6-event queue
        async with AsyncSessionLocal() as batch_setup:
            e1_obj = (
                await batch_setup.execute(select(WebhookEvent).where(WebhookEvent.id == e1_id))
            ).scalar_one()
            e1_obj.status = EventStatus.DELIVERED.value
            ep_obj = (
                await batch_setup.execute(select(Endpoint).where(Endpoint.id == ep_id))
            ).scalar_one()
            created_ids = set()
            for i in range(6):
                ev = await _add_event(batch_setup, ep_obj, corr=f"conc-{i}")
                created_ids.add(ev.id)
            await batch_setup.commit()

        async with AsyncSessionLocal() as w1_db, AsyncSessionLocal() as w2_db:
            b1, b2 = await asyncio.gather(
                claim_ready_events(w1_db, batch_size=3),
                claim_ready_events(w2_db, batch_size=3),
            )

        ids_1 = {e.id for e in b1}
        ids_2 = {e.id for e in b2}
        assert ids_1.isdisjoint(ids_2)
        assert (ids_1 | ids_2) >= created_ids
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


async def test_explain_analyze_uses_both_partial_indexes(
    db_session: AsyncSession,
) -> None:
    _, ep = await _seed_endpoint(db_session, suffix="explain")
    await _add_event(db_session, ep, corr="exp-1", ordering_key="ord_explain")

    await db_session.execute(text("SET LOCAL enable_seqscan = off"))
    plan_rows = (
        await db_session.execute(
            text(
                """
                EXPLAIN (ANALYZE, FORMAT TEXT)
                SELECT we.id
                FROM webhook_events AS we
                WHERE we.status IN ('PENDING', 'RETRYING')
                  AND we.next_retry_at <= statement_timestamp()
                  AND (
                    we.ordering_key IS NULL
                    OR NOT EXISTS (
                        SELECT 1
                        FROM webhook_events AS prev
                        WHERE prev.ordering_key IS NOT NULL
                          AND prev.endpoint_id = we.endpoint_id
                          AND prev.ordering_key = we.ordering_key
                          AND prev.sequence_id < we.sequence_id
                          AND prev.status IN ('PENDING', 'PROCESSING', 'RETRYING')
                    )
                  )
                ORDER BY we.next_retry_at ASC, we.sequence_id ASC
                LIMIT 10
                FOR UPDATE OF we SKIP LOCKED
                """
            )
        )
    ).scalars().all()

    plan_text = "\n".join(plan_rows)
    assert "ix_webhook_events_ready_queue" in plan_text
    assert "ix_webhook_events_fifo_inflight" in plan_text