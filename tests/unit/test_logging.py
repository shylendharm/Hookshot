import asyncio
import json
import logging
import sys

from app.core.logging import (
    JsonFormatter,
    configure_logging,
    get_correlation_id,
    reset_correlation_id,
    set_correlation_id,
)


def test_json_formatter_emits_valid_json_with_correlation_id() -> None:
    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="hookshot.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=10,
        msg="Ingested event %s",
        args=("evt-42",),
        exc_info=None,
    )

    token = set_correlation_id("corr-unit-1")
    try:
        formatted = formatter.format(record)
    finally:
        reset_correlation_id(token)

    parsed = json.loads(formatted)
    assert parsed["level"] == "INFO"
    assert parsed["logger"] == "hookshot.test"
    assert parsed["message"] == "Ingested event evt-42"
    assert parsed["correlation_id"] == "corr-unit-1"
    assert "timestamp" in parsed
    assert "exception" not in parsed


def test_json_formatter_includes_exception_traceback() -> None:
    formatter = JsonFormatter()
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        exc_info = sys.exc_info()

    record = logging.LogRecord(
        name="hookshot.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=42,
        msg="Worker failed",
        args=(),
        exc_info=exc_info,
    )

    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "ERROR"
    assert "RuntimeError: boom" in parsed["exception"]


def test_set_and_reset_restores_nested_correlation_ids() -> None:
    assert get_correlation_id() is None

    outer_token = set_correlation_id("outer-id")
    try:
        assert get_correlation_id() == "outer-id"
        inner_token = set_correlation_id("inner-id")
        try:
            assert get_correlation_id() == "inner-id"
        finally:
            reset_correlation_id(inner_token)
        assert get_correlation_id() == "outer-id"
    finally:
        reset_correlation_id(outer_token)

    assert get_correlation_id() is None


def test_configure_logging_attaches_single_json_handler() -> None:
    configure_logging("DEBUG")
    root = logging.getLogger()

    assert root.level == logging.DEBUG
    assert len(root.handlers) == 1
    assert isinstance(root.handlers[0].formatter, JsonFormatter)

    configure_logging("INFO")


async def test_contextvar_isolates_concurrent_async_tasks() -> None:
    async def run_task(cid: str) -> tuple[str | None, str | None]:
        token = set_correlation_id(cid)
        try:
            before_yield = get_correlation_id()
            await asyncio.sleep(0.01)
            after_yield = get_correlation_id()
            return before_yield, after_yield
        finally:
            reset_correlation_id(token)

    res_a, res_b = await asyncio.gather(run_task("corr-A"), run_task("corr-B"))

    assert res_a == ("corr-A", "corr-A")
    assert res_b == ("corr-B", "corr-B")
    assert get_correlation_id() is None