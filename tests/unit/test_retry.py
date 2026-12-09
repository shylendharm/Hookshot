import random
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import pytest

from app.core.retry import (
    DEFAULT_MAX_RETRY_AFTER_SECONDS,
    calculate_backoff_ceiling_seconds,
    calculate_effective_retry_delay_seconds,
    calculate_retry_delay_seconds,
    parse_retry_after_seconds,
)


def test_backoff_ceiling_doubles_then_clamps_at_max() -> None:
    ceilings = [
        calculate_backoff_ceiling_seconds(attempt, base_seconds=5.0, max_seconds=300.0)
        for attempt in range(1, 9)
    ]
    assert ceilings == [5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0]


def test_backoff_ceiling_handles_huge_attempt_without_overflow() -> None:
    delay = calculate_backoff_ceiling_seconds(
        10_000,
        base_seconds=5.0,
        max_seconds=300.0,
    )
    assert delay == 300.0


def test_retry_delay_full_jitter_bounds_and_spread() -> None:
    rng = random.Random(42)
    samples = [
        calculate_retry_delay_seconds(
            3,
            base_seconds=5.0,
            max_seconds=300.0,
            rng=rng,
        )
        for _ in range(50)
    ]

    assert all(0.0 <= value <= 20.0 for value in samples)
    assert min(samples) < 5.0
    assert max(samples) > 10.0
    assert len(set(samples)) == 50

    # Same seed reproduces identical sequence; default rng also stays within bounds
    assert calculate_retry_delay_seconds(3, rng=random.Random(42)) == samples[0]
    default_sample = calculate_retry_delay_seconds(1)
    assert 0.0 <= default_sample <= 5.0


@pytest.mark.parametrize(
    ("attempt", "base", "max_delay"),
    [
        (0, 5.0, 300.0),
        (-2, 5.0, 300.0),
        (1, 0.0, 300.0),
        (1, -1.0, 300.0),
        (1, 20.0, 10.0),
    ],
)
def test_backoff_rejects_invalid_inputs(
    attempt: int,
    base: float,
    max_delay: float,
) -> None:
    with pytest.raises(ValueError):
        calculate_backoff_ceiling_seconds(
            attempt,
            base_seconds=base,
            max_seconds=max_delay,
        )


@pytest.mark.parametrize(
    ("header_value", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ("45", 45.0),
        ("0", 0.0),
        ("-5", None),
        ("nan", None),
        ("inf", None),
        ("not-a-date-or-number", None),
        ("999999", DEFAULT_MAX_RETRY_AFTER_SECONDS),
    ],
)
def test_parse_retry_after_seconds_handles_numeric_and_invalid_values(
    header_value: str | None,
    expected: float | None,
) -> None:
    assert parse_retry_after_seconds(header_value) == expected


def test_parse_retry_after_seconds_handles_http_dates_and_clamping() -> None:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    future_header = format_datetime(now + timedelta(seconds=90), usegmt=True)
    past_header = format_datetime(now - timedelta(seconds=10), usegmt=True)
    huge_future = format_datetime(now + timedelta(hours=5), usegmt=True)

    assert parse_retry_after_seconds(future_header, now=now) == pytest.approx(90.0)
    assert parse_retry_after_seconds(past_header, now=now) == 0.0
    assert parse_retry_after_seconds(huge_future, now=now) == DEFAULT_MAX_RETRY_AFTER_SECONDS

    with pytest.raises(ValueError, match="positive"):
        parse_retry_after_seconds("10", max_seconds=0)


def test_effective_retry_delay_respects_retry_after_only_on_429_and_503() -> None:
    # 429 with Retry-After=45 overrides small Attempt 1 jitter [0, 5]
    delay_429 = calculate_effective_retry_delay_seconds(
        1,
        http_status_code=429,
        retry_after_header="45",
        rng=random.Random(7),
    )
    assert delay_429 == 45.0

    # 503 also respects Retry-After
    delay_503 = calculate_effective_retry_delay_seconds(
        1,
        http_status_code=503,
        retry_after_header="120",
        rng=random.Random(7),
    )
    assert delay_503 == 120.0

    # When jitter exceeds a tiny Retry-After, backoff still wins (never faster than backoff)
    delay_large_jitter = calculate_effective_retry_delay_seconds(
        5,
        http_status_code=429,
        retry_after_header="1",
        rng=random.Random(42),
    )
    assert delay_large_jitter > 1.0

    # Non-429/503 statuses (e.g. 500 or timeout None) ignore Retry-After
    delay_500 = calculate_effective_retry_delay_seconds(
        1,
        http_status_code=500,
        retry_after_header="120",
        rng=random.Random(7),
    )
    assert 0.0 <= delay_500 <= 5.0



def test_parse_retry_after_handles_floats_negative_inf_and_naive_http_date() -> None:
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    assert parse_retry_after_seconds("12.5") == pytest.approx(12.5)
    assert parse_retry_after_seconds("-inf") is None
    # RFC date without explicit tz offset should still parse safely as UTC
    assert parse_retry_after_seconds("Tue, 08 Dec 2026 12:01:00", now=now) == pytest.approx(60.0)