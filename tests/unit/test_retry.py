import random

import pytest

from app.core.retry import (
    calculate_backoff_ceiling_seconds,
    calculate_retry_delay_seconds,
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