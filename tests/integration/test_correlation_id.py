import asyncio
import uuid

import pytest
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient

from app.core.logging import get_correlation_id
from app.core.middleware import CORRELATION_ID_HEADER, CorrelationIdMiddleware
from app.main import app


async def test_middleware_generates_uuid_when_header_missing() -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health/live")

    assert response.status_code == 200
    returned_id = response.headers[CORRELATION_ID_HEADER]
    parsed_uuid = uuid.UUID(returned_id)
    assert parsed_uuid.version == 4
    assert get_correlation_id() is None


async def test_middleware_preserves_valid_incoming_header_and_sets_state() -> None:
    mini_app = FastAPI()
    mini_app.add_middleware(CorrelationIdMiddleware)

    @mini_app.get("/echo")
    async def echo(request: Request) -> dict[str, str | None]:
        return {
            "state_id": request.state.correlation_id,
            "ctx_id": get_correlation_id(),
        }

    transport = ASGITransport(app=mini_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(
            "/echo",
            headers={CORRELATION_ID_HEADER: "order-trace-42"},
        )

    assert response.status_code == 200
    assert response.headers[CORRELATION_ID_HEADER] == "order-trace-42"
    assert response.json() == {
        "state_id": "order-trace-42",
        "ctx_id": "order-trace-42",
    }
    assert get_correlation_id() is None


@pytest.mark.parametrize(
    "bad_header",
    [
        "",
        "   ",
        "bad header with spaces",
        "inject\nnewline",
        "x" * 65,
    ],
)
async def test_middleware_replaces_unsafe_or_oversized_header(bad_header: str) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(
            "/health/live",
            headers={CORRELATION_ID_HEADER: bad_header},
        )

    assert response.status_code == 200
    returned_id = response.headers[CORRELATION_ID_HEADER]
    assert returned_id != bad_header
    assert uuid.UUID(returned_id).version == 4


async def test_middleware_isolates_concurrent_requests() -> None:
    mini_app = FastAPI()
    mini_app.add_middleware(CorrelationIdMiddleware)

    @mini_app.get("/slow")
    async def slow(request: Request) -> dict[str, str | None]:
        await asyncio.sleep(0.01)
        return {
            "state_id": request.state.correlation_id,
            "ctx_id": get_correlation_id(),
        }

    transport = ASGITransport(app=mini_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp_1, resp_2 = await asyncio.gather(
            client.get("/slow", headers={CORRELATION_ID_HEADER: "req-alpha"}),
            client.get("/slow", headers={CORRELATION_ID_HEADER: "req-beta"}),
        )

    assert resp_1.headers[CORRELATION_ID_HEADER] == "req-alpha"
    assert resp_1.json() == {"state_id": "req-alpha", "ctx_id": "req-alpha"}
    assert resp_2.headers[CORRELATION_ID_HEADER] == "req-beta"
    assert resp_2.json() == {"state_id": "req-beta", "ctx_id": "req-beta"}
    assert get_correlation_id() is None


async def test_middleware_resets_contextvar_even_when_route_crashes() -> None:
    mini_app = FastAPI()
    mini_app.add_middleware(CorrelationIdMiddleware)

    @mini_app.get("/boom")
    async def boom() -> None:
        assert get_correlation_id() == "crash-trace-1"
        raise RuntimeError("Unhandled route error")

    transport = ASGITransport(app=mini_app, raise_app_exceptions=True)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        with pytest.raises(RuntimeError, match="Unhandled route error"):
            await client.get(
                "/boom",
                headers={CORRELATION_ID_HEADER: "crash-trace-1"},
            )

    assert get_correlation_id() is None


async def test_middleware_passes_through_non_http_scopes() -> None:
    seen_scopes: list[str] = []

    async def dummy_asgi(scope: dict[str, object], _receive: object, _send: object) -> None:
        seen_scopes.append(str(scope["type"]))

    middleware = CorrelationIdMiddleware(dummy_asgi)  # type: ignore[arg-type]
    await middleware({"type": "lifespan"}, None, None)  # type: ignore[arg-type]

    assert seen_scopes == ["lifespan"]



@pytest.mark.parametrize(
    ("raw_header", "expected_header"),
    [
        ("  req-trimmed-1  ", "req-trimmed-1"),
        ("a" * 64, "a" * 64),
    ],
)
async def test_middleware_trims_whitespace_and_accepts_64_char_boundary(
    raw_header: str,
    expected_header: str,
) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(
            "/health/live",
            headers={CORRELATION_ID_HEADER: raw_header},
        )

    assert response.status_code == 200
    assert response.headers[CORRELATION_ID_HEADER] == expected_header