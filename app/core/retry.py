import math
import random
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

DEFAULT_BASE_DELAY_SECONDS = 5.0
DEFAULT_MAX_DELAY_SECONDS = 300.0
DEFAULT_MAX_RETRY_AFTER_SECONDS = 3600.0
_MAX_EXPONENT = 30
_RETRY_AFTER_STATUSES = frozenset({429, 503})


def calculate_backoff_ceiling_seconds(
    attempt_number: int,
    *,
    base_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
    max_seconds: float = DEFAULT_MAX_DELAY_SECONDS,
) -> float:
    """Compute the capped exponential backoff ceiling for a 1-based attempt number."""
    if attempt_number < 1:
        raise ValueError("attempt_number must be at least 1")
    if base_seconds <= 0:
        raise ValueError("base_seconds must be positive")
    if max_seconds < base_seconds:
        raise ValueError("max_seconds must be greater than or equal to base_seconds")

    exponent = min(attempt_number - 1, _MAX_EXPONENT)
    raw_delay = base_seconds * (2**exponent)
    return min(max_seconds, raw_delay)


def calculate_retry_delay_seconds(
    attempt_number: int,
    *,
    base_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
    max_seconds: float = DEFAULT_MAX_DELAY_SECONDS,
    rng: random.Random | None = None,
) -> float:
    """Compute Full Jitter delay in [0.0, ceiling] to prevent retry storms."""
    ceiling = calculate_backoff_ceiling_seconds(
        attempt_number,
        base_seconds=base_seconds,
        max_seconds=max_seconds,
    )
    generator = rng if rng is not None else random
    return generator.uniform(0.0, ceiling)


def parse_retry_after_seconds(
    header_value: str | None,
    *,
    now: datetime | None = None,
    max_seconds: float = DEFAULT_MAX_RETRY_AFTER_SECONDS,
) -> float | None:
    """Parse RFC 9110 Retry-After (delta-seconds or HTTP-date) clamped to [0, max_seconds]."""
    if max_seconds <= 0:
        raise ValueError("max_seconds must be positive")
    if not header_value:
        return None

    cleaned = header_value.strip()
    if not cleaned:
        return None

    try:
        numeric_delay = float(cleaned)
    except ValueError:
        numeric_delay = None

    if numeric_delay is not None:
        if not math.isfinite(numeric_delay) or numeric_delay < 0:
            return None
        return min(numeric_delay, max_seconds)

    try:
        target_dt = parsedate_to_datetime(cleaned)
    except (TypeError, ValueError, IndexError):
        return None

    if target_dt.tzinfo is None:
        target_dt = target_dt.replace(tzinfo=UTC)

    reference_now = now if now is not None else datetime.now(UTC)
    if reference_now.tzinfo is None:
        reference_now = reference_now.replace(tzinfo=UTC)

    delta_seconds = (target_dt - reference_now).total_seconds()
    return min(max(0.0, delta_seconds), max_seconds)


def calculate_effective_retry_delay_seconds(
    attempt_number: int,
    *,
    http_status_code: int | None = None,
    retry_after_header: str | None = None,
    base_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
    max_backoff_seconds: float = DEFAULT_MAX_DELAY_SECONDS,
    max_retry_after_seconds: float = DEFAULT_MAX_RETRY_AFTER_SECONDS,
    now: datetime | None = None,
    rng: random.Random | None = None,
) -> float:
    """Combine Full Jitter backoff with Retry-After hints on 429/503 responses."""
    jitter_delay = calculate_retry_delay_seconds(
        attempt_number,
        base_seconds=base_seconds,
        max_seconds=max_backoff_seconds,
        rng=rng,
    )
    if http_status_code not in _RETRY_AFTER_STATUSES:
        return jitter_delay

    parsed_retry_after = parse_retry_after_seconds(
        retry_after_header,
        now=now,
        max_seconds=max_retry_after_seconds,
    )
    if parsed_retry_after is None:
        return jitter_delay
    return max(jitter_delay, parsed_retry_after)