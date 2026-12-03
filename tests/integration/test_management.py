from collections.abc import AsyncGenerator, Generator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import decrypt_secret
from app.db.session import engine, get_db
from app.main import app
from app.models import Endpoint, Tenant


@pytest.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide a savepoint-backed async DB session rolled back after each test."""
    async with engine.connect() as conn:
        trans = await conn.begin()
        async with AsyncSession(
            bind=conn,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        ) as session:
            yield session
        await trans.rollback()
    await engine.dispose()


@pytest.fixture
async def client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    """Provide an AsyncClient wired to the rolled-back DB session."""

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def reset_settings_cache() -> Generator[None, None, None]:
    """Ensure cached settings are cleared if a test overrides APP_ENV."""
    yield
    get_settings.cache_clear()


async def _provision_tenant(client: AsyncClient, name: str = "Acme") -> dict[str, object]:
    response = await client.post("/api/v1/tenants", json={"name": name})
    assert response.status_code == 201
    return response.json()


async def test_create_tenant_stores_hash_and_returns_key_once(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    response = await client.post("/api/v1/tenants", json={"name": "  FoodExpress  "})

    assert response.status_code == 201
    body = response.json()
    assert body["name"] == "FoodExpress"
    assert body["api_key"].startswith("hk_live_")
    assert body["api_key_prefix"] == body["api_key"][:12]
    assert "api_key_hash" not in body

    tenant = (
        await db_session.execute(select(Tenant).where(Tenant.id == body["id"]))
    ).scalar_one()
    assert tenant.api_key_hash != body["api_key"]
    assert len(tenant.api_key_hash) == 64


async def test_create_tenant_rejects_blank_name(client: AsyncClient) -> None:
    response = await client.post("/api/v1/tenants", json={"name": "   "})
    assert response.status_code == 422


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": "Bearer   "},
        {"Authorization": "Bearer hk_live_unknown_key"},
    ],
)
async def test_auth_rejects_missing_or_invalid_bearer_tokens(
    client: AsyncClient,
    headers: dict[str, str],
) -> None:
    response = await client.get("/api/v1/tenants/me", headers=headers)

    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


async def test_auth_rejects_inactive_tenant_with_403(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    created = await _provision_tenant(client, "Disabled Corp")
    tenant = (
        await db_session.execute(select(Tenant).where(Tenant.id == created["id"]))
    ).scalar_one()
    tenant.is_active = False
    await db_session.commit()

    response = await client.get(
        "/api/v1/tenants/me",
        headers={"Authorization": f"Bearer {created['api_key']}"},
    )
    assert response.status_code == 403


async def test_get_my_tenant_returns_safe_metadata(client: AsyncClient) -> None:
    created = await _provision_tenant(client, "Beta Corp")

    response = await client.get(
        "/api/v1/tenants/me",
        headers={"Authorization": f"Bearer {created['api_key']}"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == created["id"]
    assert body["name"] == "Beta Corp"
    assert "api_key" not in body
    assert "api_key_hash" not in body


async def test_create_endpoint_encrypts_secret_and_hides_it_on_reads(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    tenant = await _provision_tenant(client)
    auth = {"Authorization": f"Bearer {tenant['api_key']}"}

    create_resp = await client.post(
        "/api/v1/endpoints",
        headers=auth,
        json={
            "url": "https://merchant.example.com/webhooks",
            "rate_limit_per_sec": 25,
            "timeout_ms": 3000,
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["signing_secret"].startswith("whsec_")
    assert created["rate_limit_per_sec"] == 25
    assert created["timeout_ms"] == 3000

    db_ep = (
        await db_session.execute(select(Endpoint).where(Endpoint.id == created["id"]))
    ).scalar_one()
    assert db_ep.signing_secret_encrypted != created["signing_secret"]
    assert decrypt_secret(db_ep.signing_secret_encrypted) == created["signing_secret"]

    list_resp = await client.get("/api/v1/endpoints", headers=auth)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1
    assert "signing_secret" not in list_resp.json()[0]
    assert "signing_secret_encrypted" not in list_resp.json()[0]

    get_resp = await client.get(f"/api/v1/endpoints/{created['id']}", headers=auth)
    assert get_resp.status_code == 200
    assert "signing_secret" not in get_resp.json()


async def test_patch_endpoint_updates_only_supplied_fields(client: AsyncClient) -> None:
    tenant = await _provision_tenant(client)
    auth = {"Authorization": f"Bearer {tenant['api_key']}"}

    created = (
        await client.post(
            "/api/v1/endpoints",
            headers=auth,
            json={"url": "https://merchant.example.com/v1"},
        )
    ).json()

    pause_resp = await client.patch(
        f"/api/v1/endpoints/{created['id']}",
        headers=auth,
        json={"is_active": False},
    )
    assert pause_resp.status_code == 200
    paused = pause_resp.json()
    assert paused["is_active"] is False
    assert paused["url"] == "https://merchant.example.com/v1"
    assert paused["timeout_ms"] == 5000

    update_resp = await client.patch(
        f"/api/v1/endpoints/{created['id']}",
        headers=auth,
        json={"url": "https://merchant.example.com/v2", "rate_limit_per_sec": 100},
    )
    assert update_resp.status_code == 200
    assert update_resp.json()["url"] == "https://merchant.example.com/v2"
    assert update_resp.json()["rate_limit_per_sec"] == 100


async def test_cross_tenant_access_returns_404(client: AsyncClient) -> None:
    tenant_a = await _provision_tenant(client, "Tenant A")
    tenant_b = await _provision_tenant(client, "Tenant B")

    ep_a = (
        await client.post(
            "/api/v1/endpoints",
            headers={"Authorization": f"Bearer {tenant_a['api_key']}"},
            json={"url": "https://a.example.com/hook"},
        )
    ).json()

    auth_b = {"Authorization": f"Bearer {tenant_b['api_key']}"}
    assert (await client.get("/api/v1/endpoints", headers=auth_b)).json() == []
    assert (await client.get(f"/api/v1/endpoints/{ep_a['id']}", headers=auth_b)).status_code == 404
    assert (
        await client.patch(
            f"/api/v1/endpoints/{ep_a['id']}",
            headers=auth_b,
            json={"is_active": False},
        )
    ).status_code == 404


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://example.com/hook",
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        f"https://example.com/{'a' * 2040}",
    ],
)
async def test_ssrf_blocks_always_forbidden_urls(
    client: AsyncClient,
    bad_url: str,
) -> None:
    tenant = await _provision_tenant(client)
    resp = await client.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {tenant['api_key']}"},
        json={"url": bad_url},
    )
    assert resp.status_code == 422


@pytest.mark.parametrize(
    "prod_bad_url",
    [
        "http://merchant.example.com/hook",
        "https://localhost:8000/hook",
        "https://127.0.0.1/hook",
        "https://10.0.0.12/hook",
        "https://redis.internal/hook",
    ],
)
async def test_ssrf_blocks_private_and_non_https_urls_in_production(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    prod_bad_url: str,
) -> None:
    tenant = await _provision_tenant(client)
    auth = {"Authorization": f"Bearer {tenant['api_key']}"}

    created = (
        await client.post(
            "/api/v1/endpoints",
            headers=auth,
            json={"url": "https://valid.example.com/hook"},
        )
    ).json()

    monkeypatch.setenv("APP_ENV", "production")
    get_settings.cache_clear()

    post_resp = await client.post(
        "/api/v1/endpoints",
        headers=auth,
        json={"url": prod_bad_url},
    )
    assert post_resp.status_code == 422

    patch_resp = await client.patch(
        f"/api/v1/endpoints/{created['id']}",
        headers=auth,
        json={"url": prod_bad_url},
    )
    assert patch_resp.status_code == 422