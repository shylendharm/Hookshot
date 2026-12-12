import json
import logging
import time
from datetime import UTC, datetime, timedelta

import httpx
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import func, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.metrics import (
    IN_FLIGHT_DELIVERIES,
    classify_delivery_status,
    record_circuit_trip,
    record_delivery_outcome,
)
from app.core.retry import calculate_retry_delay_seconds, parse_retry_after_seconds
from app.core.security import decrypt_secret
from app.core.signing import SIGNATURE_HEADER, build_signature_header
from app.core.ssrf import assert_safe_delivery_url
from app.models import DeliveryAttempt, EventStatus, WebhookEvent
from app.services.circuit_breaker import (
    CircuitState,
    check_circuit,
    record_circuit_failure,
    record_circuit_success,
)
from app.services.rate_limiter import acquire_rate_limit

logger = logging.getLogger(__name__)

MAX_RESPONSE_BODY_CHARS = 2000
MAX_RESPONSE_BODY_BYTES = 16_384
MAX_ERROR_MESSAGE_CHARS = 1000


def _build_outbound_headers(
    event: WebhookEvent,
    attempt_number: int,
    signature_header: str,
) -> dict[str, str]:
    """Combine custom headers with authoritative Hookshot and HMAC headers."""
    headers = {str(key): str(val) for key, val in (event.headers or {}).items()}
    headers["Content-Type"] = "application/json"
    headers["X-Correlation-ID"] = event.correlation_id
    headers["X-Hookshot-Event-ID"] = str(event.id)
    headers["X-Hookshot-Event-Type"] = event.event_type
    headers["X-Hookshot-Delivery-Attempt"] = str(attempt_number)
    headers[SIGNATURE_HEADER] = signature_header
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


async def _reschedule_without_attempt(
    db: AsyncSession,
    *,
    event: WebhookEvent,
    delay_ms: int = 0,
) -> EventStatus:
    """Release a claimed event back to RETRYING without burning an attempt."""
    next_retry = func.statement_timestamp()
    if delay_ms > 0:
        next_retry = next_retry + timedelta(milliseconds=delay_ms)

    await db.execute(
        update(WebhookEvent)
        .where(WebhookEvent.id == event.id)
        .values(
            status=EventStatus.RETRYING.value,
            next_retry_at=next_retry,
            locked_at=None,
        )
    )
    await db.commit()
    return EventStatus.RETRYING


async def deliver_event(
    *,
    db: AsyncSession,
    http_client: httpx.AsyncClient,
    event: WebhookEvent,
    worker_id: str,
    redis: Redis | None = None,
) -> EventStatus:
    """Dispatch one claimed event with circuit breaker, rate limit, HMAC, and backoff."""
    if event.endpoint is None:
        raise ValueError("WebhookEvent.endpoint must be loaded before delivery")

    if not event.endpoint.is_active:
        record_delivery_outcome(outcome="deferred", status_class="endpoint_paused")
        return await _reschedule_without_attempt(db, event=event)

    if redis is not None:
        try:
            cb_result = await check_circuit(redis, endpoint_id=event.endpoint.id)
        except (RedisError, OSError) as exc:
            logger.warning("Circuit breaker check failed open for %s: %s", event.endpoint.id, exc)
        else:
            if not cb_result.allowed:
                logger.info(
                    "Circuit %s blocked delivery for endpoint %s (retry_after_ms=%d)",
                    cb_result.state.value,
                    event.endpoint.id,
                    cb_result.retry_after_ms,
                )
                record_delivery_outcome(outcome="deferred", status_class="circuit_open")
                return await _reschedule_without_attempt(
                    db, event=event, delay_ms=cb_result.retry_after_ms
                )

        try:
            rate_result = await acquire_rate_limit(
                redis,
                endpoint_id=event.endpoint.id,
                limit=event.endpoint.rate_limit_per_sec,
            )
        except (RedisError, OSError) as exc:
            logger.warning("Rate limiter check failed open for %s: %s", event.endpoint.id, exc)
        else:
            if not rate_result.allowed:
                logger.info(
                    "Rate limit reached for endpoint %s (%d/%d; retry_after_ms=%d)",
                    event.endpoint.id,
                    rate_result.current_count,
                    rate_result.limit,
                    rate_result.retry_after_ms,
                )
                record_delivery_outcome(outcome="deferred", status_class="rate_limited")
                return await _reschedule_without_attempt(
                    db, event=event, delay_ms=rate_result.retry_after_ms
                )

    attempt_number = event.attempt_count + 1
    body_bytes = json.dumps(
        event.payload,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    raw_secret = decrypt_secret(event.endpoint.signing_secret_encrypted)
    previous_secret: str | None = None
    if (
        event.endpoint.previous_signing_secret_encrypted
        and event.endpoint.secret_grace_until is not None
        and datetime.now(UTC) < event.endpoint.secret_grace_until
    ):
        previous_secret = decrypt_secret(event.endpoint.previous_signing_secret_encrypted)

    signature_header = build_signature_header(
        secret=raw_secret,
        body=body_bytes,
        previous_secret=previous_secret,
    )
    outbound_headers = _build_outbound_headers(event, attempt_number, signature_header)
    timeout = httpx.Timeout(event.endpoint.timeout_ms / 1000.0)

    http_status_code: int | None = None
    response_body: str | None = None
    error_message: str | None = None
    retry_after_header: str | None = None

    started_at = time.perf_counter()
    IN_FLIGHT_DELIVERIES.inc()
    try:
        await assert_safe_delivery_url(event.endpoint.url)
        async with http_client.stream(
            "POST",
            event.endpoint.url,
            content=body_bytes,
            headers=outbound_headers,
            timeout=timeout,
            follow_redirects=False,
        ) as response:
            http_status_code = response.status_code
            retry_after_header = response.headers.get("Retry-After")
            chunks: list[bytes] = []
            collected = 0
            async for chunk in response.aiter_bytes():
                remaining = MAX_RESPONSE_BODY_BYTES - collected
                if remaining <= 0:
                    break
                slice_bytes = chunk[:remaining]
                chunks.append(slice_bytes)
                collected += len(slice_bytes)
            response_body = _truncate(
                b"".join(chunks).decode(errors="replace"),
                MAX_RESPONSE_BODY_CHARS,
            )
            if not (200 <= response.status_code < 300):
                error_message = f"Destination returned HTTP {response.status_code}"
    except ValueError as exc:
        error_message = _truncate(
            f"Blocked by SSRF policy: {exc}",
            MAX_ERROR_MESSAGE_CHARS,
        )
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
    finally:
        IN_FLIGHT_DELIVERIES.dec()

    duration_seconds = max(0.0, time.perf_counter() - started_at)
    latency_ms = int(duration_seconds * 1000)
    next_status = _next_status_for_outcome(
        http_status_code=http_status_code,
        attempt_number=attempt_number,
        max_attempts=event.max_attempts,
    )

    if redis is not None:
        try:
            if next_status == EventStatus.DELIVERED:
                await record_circuit_success(redis, endpoint_id=event.endpoint.id)
            else:
                cb_update = await record_circuit_failure(redis, endpoint_id=event.endpoint.id)
                if cb_update.state == CircuitState.OPEN:
                    record_circuit_trip()
        except (RedisError, OSError) as exc:
            logger.warning(
                "Circuit breaker state update failed for %s: %s",
                event.endpoint.id,
                exc,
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
        delay_seconds = calculate_retry_delay_seconds(attempt_number)
        if http_status_code in (429, 503):
            retry_after_seconds = parse_retry_after_seconds(retry_after_header)
            if retry_after_seconds is not None:
                delay_seconds = max(delay_seconds, retry_after_seconds)
        event_updates["next_retry_at"] = func.statement_timestamp() + timedelta(
            seconds=delay_seconds
        )

    await db.execute(
        update(WebhookEvent).where(WebhookEvent.id == event.id).values(**event_updates)
    )
    await db.commit()
    record_delivery_outcome(
        outcome=next_status.value.lower(),
        status_class=classify_delivery_status(
            http_status_code=http_status_code,
            error_message=error_message,
        ),
        latency_seconds=duration_seconds,
    )

    logger.info(
        "Delivery attempt %d for event %s finished with status=%s http=%s latency_ms=%d",
        attempt_number,
        event.id,
        next_status.value,
        http_status_code,
        latency_ms,
    )
    return next_status