import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from pytest_mock import MockerFixture

from app.core.config import get_settings
from app.main import app, lifespan


async def test_lifespan_skips_embedded_worker_when_disabled(
    mocker: MockerFixture,
) -> None:
    disabled_settings = get_settings().model_copy(update={"RUN_EMBEDDED_WORKER": False})
    mocker.patch("app.main.get_settings", return_value=disabled_settings)
    worker_spy = mocker.patch("app.main.run_worker_loop")
    close_redis_spy = mocker.patch("app.main.close_redis", autospec=True)
    dispose_spy = AsyncMock()
    mocker.patch("app.main.engine", SimpleNamespace(dispose=dispose_spy))

    async with lifespan(app):
        pass

    worker_spy.assert_not_called()
    close_redis_spy.assert_awaited_once()
    dispose_spy.assert_awaited_once()


async def test_lifespan_starts_and_stops_embedded_worker_before_closing_pools(
    mocker: MockerFixture,
) -> None:
    enabled_settings = get_settings().model_copy(update={"RUN_EMBEDDED_WORKER": True})
    mocker.patch("app.main.get_settings", return_value=enabled_settings)

    events: list[str] = []
    seen_worker_ids: list[str | None] = []

    async def fake_worker_loop(
        *,
        stop_event: asyncio.Event | None = None,
        worker_id: str | None = None,
    ) -> None:
        assert stop_event is not None
        seen_worker_ids.append(worker_id)
        events.append("worker_started")
        await stop_event.wait()
        events.append("worker_stopped")

    async def fake_close_redis() -> None:
        events.append("redis_closed")

    async def fake_dispose() -> None:
        events.append("engine_disposed")

    mocker.patch("app.main.run_worker_loop", side_effect=fake_worker_loop)
    mocker.patch("app.main.close_redis", side_effect=fake_close_redis)
    mocker.patch("app.main.engine", SimpleNamespace(dispose=fake_dispose))

    async with lifespan(app):
        await asyncio.sleep(0)
        assert events == ["worker_started"]

    assert seen_worker_ids == ["embedded-worker"]
    assert events == [
        "worker_started",
        "worker_stopped",
        "redis_closed",
        "engine_disposed",
    ]


async def test_lifespan_cancels_hung_embedded_worker_after_timeout(
    mocker: MockerFixture,
) -> None:
    enabled_settings = get_settings().model_copy(update={"RUN_EMBEDDED_WORKER": True})
    mocker.patch("app.main.get_settings", return_value=enabled_settings)

    worker_cancelled = False

    async def hung_worker_loop(**_kwargs: object) -> None:
        nonlocal worker_cancelled
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            worker_cancelled = True
            raise

    mocker.patch("app.main.run_worker_loop", side_effect=hung_worker_loop)
    mocker.patch("app.main.asyncio.wait_for", side_effect=TimeoutError)
    close_redis_spy = mocker.patch("app.main.close_redis", autospec=True)
    dispose_spy = AsyncMock()
    mocker.patch("app.main.engine", SimpleNamespace(dispose=dispose_spy))

    async with lifespan(app):
        await asyncio.sleep(0)

    assert worker_cancelled is True
    close_redis_spy.assert_awaited_once()
    dispose_spy.assert_awaited_once()