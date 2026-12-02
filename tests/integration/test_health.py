from collections.abc import AsyncGenerator

import pytest
from httpx import ASGITransport, AsyncClient
from pytest_mock import MockerFixture

import app.core.redis as redis_module
from app.core.redis import close_redis, get_redis, get_redis_client
from app.db.session import engine, get_db
from app.main import app, lifespan


@pytest.fixture(autouse=True)
async def cleanup_pools() -> AsyncGenerator[None, None]:
    """Dispose DB and Redis connection pools after each test's event loop."""
    yield
    app.dependency_overrides.clear()
    await close_redis()
    await engine.dispose()


async def test_liveness_returns_200() -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health/live")

    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


async def test_readiness_returns_200_when_dependencies_healthy() -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health/ready")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "checks": {"postgres": "ok", "redis": "ok"},
    }


async def test_readiness_returns_503_when_redis_unavailable() -> None:
    class FailingRedis:
        async def ping(self) -> None:
            raise ConnectionError("Simulated Redis outage")

    app.dependency_overrides[get_redis] = lambda: FailingRedis()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "checks": {"postgres": "ok", "redis": "unavailable"},
    }

async def test_readiness_returns_503_when_postgres_unavailable() -> None:
    class FailingSession:
        async def execute(self, _statement: object) -> None:
            raise ConnectionError("Simulated PostgreSQL outage")

    async def override_get_db() -> AsyncGenerator[FailingSession, None]:
        yield FailingSession()

    app.dependency_overrides[get_db] = override_get_db

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "checks": {"postgres": "unavailable", "redis": "ok"},
    }

async def test_lifespan_closes_active_redis_pool_on_shutdown() -> None:
    async with lifespan(app):
        client = get_redis_client()
        assert await client.ping() is True
        assert redis_module._redis_client is not None

    assert redis_module._redis_client is None

async def test_get_db_rolls_back_on_exception(mocker: MockerFixture) -> None:
    gen = get_db()
    session = await gen.__anext__()
    rollback_spy = mocker.spy(session, "rollback")

    with pytest.raises(RuntimeError, match="Simulated route crash"):
        await gen.athrow(RuntimeError("Simulated route crash"))

    rollback_spy.assert_awaited_once()