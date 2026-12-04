import random

DEFAULT_BASE_DELAY_SECONDS = 5.0
DEFAULT_MAX_DELAY_SECONDS = 300.0
_MAX_EXPONENT = 30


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