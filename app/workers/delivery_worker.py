import asyncio
import logging
import os
import signal
import socket
import time

import httpx
from prometheus_client import start_http_server
from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.logging import configure_logging, reset_correlation_id, set_correlation_id
from app.core.redis import close_redis, get_redis_client
from app.db.session import AsyncSessionLocal, engine
from app.models import EventStatus, WebhookEvent
from app.services.delivery_service import deliver_event
from app.services.queue_service import (
    claim_ready_events,
    reclaim_stale_processing_events,
)

logger = logging.getLogger(__name__)


def default_worker_id() -> str:
    """Build a unique worker identifier from hostname and process ID."""
    return f"worker-{socket.gethostname()}-{os.getpid()}"


async def process_one_event(
    event: WebhookEvent,
    *,
    http_client: httpx.AsyncClient,
    worker_id: str,
    redis: Redis | None = None,
) -> EventStatus:
    """Deliver a single claimed event using its own DB session and correlation context."""
    token = set_correlation_id(event.correlation_id)
    try:
        async with AsyncSessionLocal() as db:
            return await deliver_event(
                db=db,
                http_client=http_client,
                event=event,
                worker_id=worker_id,
                redis=redis,
            )
    finally:
        reset_correlation_id(token)


async def run_worker_tick(
    *,
    http_client: httpx.AsyncClient,
    worker_id: str,
    batch_size: int = 10,
    reclaim_stale: bool = False,
    lease_seconds: int = 60,
    redis: Redis | None =  None,
) -> int:
    """Execute one poll cycle: optionally reap stale locks, claim batch, and deliver."""
    if reclaim_stale:
        async with AsyncSessionLocal() as reap_db:
            await reclaim_stale_processing_events(reap_db, lease_seconds=lease_seconds)

    async with AsyncSessionLocal() as claim_db:
        events = await claim_ready_events(claim_db, batch_size=batch_size)

    if not events:
        return 0

    results = await asyncio.gather(
        *(
            process_one_event(event, http_client=http_client, worker_id=worker_id, redis = redis,)
            for event in events
        ),
        return_exceptions=True,
    )

    for event, result in zip(events, results, strict=True):
        if isinstance(result, Exception):
            logger.error(
                "Unexpected error delivering event %s: %s",
                event.id,
                result,
                exc_info=result,
            )

    return len(events)


async def run_worker_loop(
    *,
    stop_event: asyncio.Event | None = None,
    poll_interval: float = 0.5,
    batch_size: int = 10,
    reaper_interval: float = 30.0,
    lease_seconds: int = 60,
    http_client: httpx.AsyncClient | None = None,
    redis: Redis | None = None,
    worker_id: str | None = None,
) -> None:
    """Continuously poll and deliver webhooks until stop_event is set."""
    shutdown = stop_event or asyncio.Event()
    resolved_worker_id = worker_id or default_worker_id()
    owns_client = http_client is None
    owns_redis = redis is None
    client = http_client or httpx.AsyncClient(
        limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
    )
    redis_client = redis or get_redis_client()

    last_reap_at = 0.0
    logger.info("Worker %s started (batch_size=%d)", resolved_worker_id, batch_size)

    try:
        while not shutdown.is_set():
            now = time.monotonic()
            should_reap = (now - last_reap_at) >= reaper_interval
            if should_reap:
                last_reap_at = now

            try:
                processed = await run_worker_tick(
                    http_client=client,
                    worker_id=resolved_worker_id,
                    batch_size=batch_size,
                    reclaim_stale=should_reap,
                    lease_seconds=lease_seconds,
                    redis=redis_client,
                )
            except Exception:
                logger.exception(
                    "Worker %s tick failed; continuing after backoff",
                    resolved_worker_id,
                )
                processed = 0

            if processed == 0 and not shutdown.is_set():
                try:
                    await asyncio.wait_for(shutdown.wait(), timeout=poll_interval)
                except TimeoutError:
                    pass
    finally:
        logger.info("Worker %s shutting down gracefully", resolved_worker_id)
        if owns_client:
            await client.aclose()
        if owns_redis:
            await close_redis()
        await engine.dispose()


async def _run_with_signals() -> None:
    """Install cross-platform SIGINT/SIGTERM handlers and run the worker loop."""
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _handle_signal(_signum: int, _frame: object) -> None:
        loop.call_soon_threadsafe(stop_event.set)

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    await run_worker_loop(stop_event=stop_event)


def main() -> None:
    """Entrypoint for `python -m app.workers.delivery_worker`."""
    settings = get_settings()
    configure_logging(settings.LOG_LEVEL)
    metrics_port = int(os.environ.get("WORKER_METRICS_PORT", "0"))
    if metrics_port > 0:
        start_http_server(metrics_port)
        logger.info("Worker Prometheus metrics listening on port %d", metrics_port)
    asyncio.run(_run_with_signals())


if __name__ == "__main__":
    main()