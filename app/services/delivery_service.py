import json
import logging
import time
from datetime import timedelta

import httpx
from sqlalchemy import func, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import DeliveryAttempt, EventStatus, WebhookEvent

logger = logging.getLogger(__name__)

MAX_RESPONSE_BODY_CHARS = 2000
MAX_ERROR_MESSAGE_CHARS = 1000
DEFAULT_RETRY_DELAY_SECONDS = 5


def _build_outbound_headers(event: WebhookEvent, attempt_number: int) -> dict[str, str]:
    """Combine custom headers with authoritative Hookshot delivery headers."""
    headers = {str(key): str(val) for key, val in (event.headers or {}).items()}
    headers["Content-Type"] = "application/json"
    headers["X-Correlation-ID"] = event.correlation_id
    headers["X-Hookshot-Event-ID"] = str(event.id)
    headers["X-Hookshot-Event-Type"] = event.event_type
    headers["X-Hookshot-Delivery-Attempt"] = str(attempt_number)
    return headers


def _truncate(value: str | None, limit: int) -> str | None:
    """Return None for empty text or truncate safely to limit characters."""
    if not value:
        return None
    if len(value) <= limit:
        return value
    return value[:limit]


def _next_status_for_outcome(
    *,
    http_status_code: int | None,
    attempt_number: int,
    max_attempts: int,
) -> EventStatus:
    """Determine next lifecycle state from HTTP status and remaining attempts."""
    if http_status_code is not None and 200 <= http_status_code < 300:
        return EventStatus.DELIVERED
    if attempt_number < max_attempts:
        return EventStatus.RETRYING
    return EventStatus.FAILED


async def deliver_event(
    *,
    db: AsyncSession,
    http_client: httpx.AsyncClient,
    event: WebhookEvent,
    worker_id: str,
) -> EventStatus:
    """Dispatch one claimed event via HTTP POST and record the attempt atomically."""
    if event.endpoint is None:
        raise ValueError("WebhookEvent.endpoint must be loaded before delivery")

    if not event.endpoint.is_active:
        await db.execute(
            update(WebhookEvent)
            .where(WebhookEvent.id == event.id)
            .values(
                status=EventStatus.RETRYING.value,
                next_retry_at=func.statement_timestamp(),
                locked_at=None,
            )
        )
        await db.commit()
        return EventStatus.RETRYING

    attempt_number = event.attempt_count + 1
    body_bytes = json.dumps(
        event.payload,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    outbound_headers = _build_outbound_headers(event, attempt_number)
    timeout = httpx.Timeout(event.endpoint.timeout_ms / 1000.0)

    http_status_code: int | None = None
    response_body: str | None = None
    error_message: str | None = None

    started_at = time.perf_counter()
    try:
        response = await http_client.post(
            event.endpoint.url,
            content=body_bytes,
            headers=outbound_headers,
            timeout=timeout,
            follow_redirects=False,
        )
        http_status_code = response.status_code
        response_body = _truncate(response.text, MAX_RESPONSE_BODY_CHARS)
        if not (200 <= response.status_code < 300):
            error_message = f"Destination returned HTTP {response.status_code}"
    except httpx.TimeoutException as exc:
        error_message = _truncate(
            f"Request timed out after {event.endpoint.timeout_ms}ms: {exc.__class__.__name__}",
            MAX_ERROR_MESSAGE_CHARS,
        )
    except httpx.HTTPError as exc:
        error_message = _truncate(
            f"HTTP transport error ({exc.__class__.__name__}): {exc}",
            MAX_ERROR_MESSAGE_CHARS,
        )

    latency_ms = max(0, int((time.perf_counter() - started_at) * 1000))
    next_status = _next_status_for_outcome(
        http_status_code=http_status_code,
        attempt_number=attempt_number,
        max_attempts=event.max_attempts,
    )

    attempt = DeliveryAttempt(
        event_id=event.id,
        attempt_number=attempt_number,
        http_status_code=http_status_code,
        latency_ms=latency_ms,
        response_body=response_body,
        error_message=error_message,
        worker_id=worker_id,
    )
    db.add(attempt)

    event_updates: dict[str, object] = {
        "status": next_status.value,
        "attempt_count": attempt_number,
        "locked_at": None,
    }
    if next_status == EventStatus.RETRYING:
        event_updates["next_retry_at"] = func.statement_timestamp() + timedelta(
            seconds=DEFAULT_RETRY_DELAY_SECONDS
        )

    await db.execute(
        update(WebhookEvent).where(WebhookEvent.id == event.id).values(**event_updates)
    )
    await db.commit()

    logger.info(
        "Delivery attempt %d for event %s finished with status=%s http=%s latency_ms=%d",
        attempt_number,
        event.id,
        next_status.value,
        http_status_code,
        latency_ms,
    )
    return next_status