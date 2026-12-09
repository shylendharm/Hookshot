from collections.abc import AsyncGenerator

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app


@pytest.fixture
async def ui_client() -> AsyncGenerator[AsyncClient, None]:
    """Provide a lightweight AsyncClient for UI and static asset tests."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


async def test_root_serves_dashboard_html_with_cache_and_correlation_headers(
    ui_client: AsyncClient,
) -> None:
    resp = await ui_client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert resp.headers.get("cache-control") == "no-cache"
    assert resp.headers.get("x-correlation-id")
    assert "Hookshot" in resp.text
    assert "/static/styles.css" in resp.text
    assert "/static/app.js" in resp.text


async def test_static_css_and_js_assets_serve_compressed(
    ui_client: AsyncClient,
) -> None:
    css_resp = await ui_client.get("/static/styles.css", headers={"Accept-Encoding": "gzip"})
    assert css_resp.status_code == 200
    assert "text/css" in css_resp.headers["content-type"]
    assert css_resp.headers.get("content-encoding") == "gzip"
    assert "--surface" in css_resp.text

    js_resp = await ui_client.get("/static/app.js", headers={"Accept-Encoding": "gzip"})
    assert js_resp.status_code == 200
    assert "javascript" in js_resp.headers["content-type"]
    assert js_resp.headers.get("content-encoding") == "gzip"
    assert "signHmacSha256Hex" in js_resp.text
    assert "escapeHtml" in js_resp.text


async def test_missing_static_asset_returns_404(ui_client: AsyncClient) -> None:
    resp = await ui_client.get("/static/does-not-exist.js")
    assert resp.status_code == 404


async def test_openapi_excludes_root_ui_and_includes_observability_routes(
    ui_client: AsyncClient,
) -> None:
    resp = await ui_client.get("/openapi.json")
    assert resp.status_code == 200
    paths = resp.json()["paths"]
    assert "/" not in paths
    assert "/api/v1/metrics" in paths
    assert "/api/v1/events" in paths
    assert "/api/v1/endpoints/{endpoint_id}/circuit" in paths
    assert "/api/v1/endpoints/{endpoint_id}/rotate-secret" in paths