import json
import uuid
from collections.abc import AsyncGenerator, Generator
from types import SimpleNamespace

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pytest_mock import MockerFixture
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import encrypt_secret
from app.db.session import engine, get_db
from app.main import app
from app.models import (
    AIDiagnosis,
    DeliveryAttempt,
    Endpoint,
    EventStatus,
    FailureCategory,
    ReplaySafety,
    WebhookEvent,
)
from app.schemas.ai_triage import GeminiDiagnosisOutput
from app.services.ai_triage_service import (
    _build_fallback_diagnosis,
    _call_gemini_triage,
)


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
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def reset_settings_cache() -> Generator[None, None, None]:
    yield
    get_settings.cache_clear()


async def _seed_failed_event(
    client: AsyncClient,
    db_session: AsyncSession,
    *,
    name: str = "AI Triage Corp",
    url: str = "https://merchant.example.com/webhooks?token=super_secret_url_param",
    status: EventStatus = EventStatus.FAILED,
    http_status_code: int | None = 503,
) -> tuple[str, Endpoint, WebhookEvent]:
    t_resp = await client.post("/api/v1/tenants", json={"name": name})
    api_key = t_resp.json()["api_key"]
    ep_resp = await client.post(
        "/api/v1/endpoints",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"url": url},
    )
    ep_id = ep_resp.json()["id"]
    endpoint = (
        await db_session.execute(select(Endpoint).where(Endpoint.id == ep_id))
    ).scalar_one()
    endpoint.signing_secret_encrypted = encrypt_secret("whsec_triage_test")

    ev = WebhookEvent(
        endpoint_id=endpoint.id,
        correlation_id="corr-ai-triage",
        event_type="invoice.payment_failed",
        payload={"order_id": 42, "customer_email": "vip@acme.com"},
        headers={"Authorization": "Bearer secret_hdr_tok", "X-Source": "billing"},
        status=status.value,
        attempt_count=5 if status == EventStatus.FAILED else 1,
        max_attempts=5,
    )
    db_session.add(ev)
    await db_session.flush()

    db_session.add(
        DeliveryAttempt(
            event_id=ev.id,
            attempt_number=1,
            http_status_code=http_status_code,
            latency_ms=145,
            response_body="Auth error with Bearer leak_tok_99",
            error_message="Upstream rejected request for vip@acme.com",
            worker_id="w-1",
        )
    )
    await db_session.commit()
    return api_key, endpoint, ev


async def test_diagnose_redacts_secrets_caches_in_db_and_supports_refresh(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    mocker: MockerFixture,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaFakeGeminiTestKey123456")
    get_settings.cache_clear()

    api_key, _, ev = await _seed_failed_event(client, db_session)
    captured_contexts: list[dict[str, object]] = []

    async def fake_gemini(context: dict[str, object], **_kwargs: object) -> GeminiDiagnosisOutput:
        captured_contexts.append(context)
        return GeminiDiagnosisOutput(
            failure_category=FailureCategory.DESTINATION_UNAVAILABLE,
            replay_safety=ReplaySafety.SAFE_TO_REPLAY,
            root_cause=f"Attempt #{len(captured_contexts)}: Receiver returned 503.",
            suggested_fix="Wait for recovery and replay.",
        )

    spy_call = mocker.patch(
        "app.services.ai_triage_service._call_gemini_triage",
        side_effect=fake_gemini,
    )
    auth = {"Authorization": f"Bearer {api_key}"}

    # 1st call -> misses cache, calls Gemini, persists to ai_diagnoses
    resp_1 = await client.post(f"/api/v1/dlq/{ev.id}/diagnose", headers=auth)
    assert resp_1.status_code == 200
    body_1 = resp_1.json()
    assert body_1["cached"] is False
    assert body_1["degraded"] is False
    assert body_1["failure_category"] == "DESTINATION_UNAVAILABLE"
    assert body_1["replay_safety"] == "SAFE_TO_REPLAY"
    assert "Attempt #1" in body_1["root_cause"]
    assert spy_call.await_count == 1

    # Verify zero secrets or PII leaked into Gemini prompt context
    dumped_ctx = json.dumps(captured_contexts[0])
    for leaked in ("super_secret_url_param", "secret_hdr_tok", "vip@acme.com", "leak_tok_99"):
        assert leaked not in dumped_ctx
    assert "order_id" in dumped_ctx
    assert "/webhooks" in dumped_ctx

    # 2nd call -> served from PostgreSQL cache (0 extra Gemini calls)
    resp_2 = await client.post(f"/api/v1/dlq/{ev.id}/diagnose", headers=auth)
    assert resp_2.status_code == 200
    assert resp_2.json()["cached"] is True
    assert resp_2.json()["degraded"] is False
    assert spy_call.await_count == 1

    # 3rd call with ?refresh=true -> calls Gemini again and upserts single DB row
    resp_3 = await client.post(f"/api/v1/dlq/{ev.id}/diagnose?refresh=true", headers=auth)
    assert resp_3.status_code == 200
    assert resp_3.json()["cached"] is False
    assert "Attempt #2" in resp_3.json()["root_cause"]
    assert spy_call.await_count == 2

    row_count = (
        await db_session.execute(
            select(func.count()).select_from(AIDiagnosis).where(AIDiagnosis.event_id == ev.id)
        )
    ).scalar_one()
    assert row_count == 1


async def test_diagnose_degrades_gracefully_when_api_key_missing(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    get_settings.cache_clear()

    api_key, _, ev = await _seed_failed_event(client, db_session, http_status_code=503)

    resp = await client.post(
        f"/api/v1/dlq/{ev.id}/diagnose",
        headers={"Authorization": f"Bearer {api_key}"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["degraded"] is True
    assert body["cached"] is False
    assert body["model_name"] == "rule-based-fallback"
    assert body["failure_category"] == "DESTINATION_UNAVAILABLE"
    assert body["replay_safety"] == "SAFE_TO_REPLAY"

    cached = (
        await db_session.execute(select(AIDiagnosis).where(AIDiagnosis.event_id == ev.id))
    ).scalar_one_or_none()
    assert cached is None


@pytest.mark.parametrize(
    "exc",
    [
        TimeoutError("Gemini timed out"),
        ValueError("Empty response"),
        httpx.ConnectError("Connection refused"),
    ],
)
async def test_diagnose_degrades_gracefully_on_gemini_failures(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    mocker: MockerFixture,
    exc: Exception,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaFakeGeminiTestKey123456")
    get_settings.cache_clear()

    api_key, _, ev = await _seed_failed_event(client, db_session, http_status_code=401)
    mocker.patch("app.services.ai_triage_service._call_gemini_triage", side_effect=exc)

    resp = await client.post(
        f"/api/v1/dlq/{ev.id}/diagnose",
        headers={"Authorization": f"Bearer {api_key}"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["degraded"] is True
    assert body["failure_category"] == "AUTH_OR_SIGNATURE_ERROR"
    assert body["replay_safety"] == "FIX_ENDPOINT_CONFIG"


@pytest.mark.parametrize(
    ("status_code", "expected_category", "expected_safety"),
    [
        (401, FailureCategory.AUTH_OR_SIGNATURE_ERROR, ReplaySafety.FIX_ENDPOINT_CONFIG),
        (403, FailureCategory.AUTH_OR_SIGNATURE_ERROR, ReplaySafety.FIX_ENDPOINT_CONFIG),
        (400, FailureCategory.PAYLOAD_OR_SCHEMA_ERROR, ReplaySafety.FIX_PAYLOAD_FIRST),
        (422, FailureCategory.PAYLOAD_OR_SCHEMA_ERROR, ReplaySafety.FIX_PAYLOAD_FIRST),
        (404, FailureCategory.ENDPOINT_MISCONFIGURATION, ReplaySafety.FIX_ENDPOINT_CONFIG),
        (302, FailureCategory.ENDPOINT_MISCONFIGURATION, ReplaySafety.FIX_ENDPOINT_CONFIG),
        (429, FailureCategory.RATE_LIMITED_BY_DESTINATION, ReplaySafety.SAFE_TO_REPLAY),
        (500, FailureCategory.DESTINATION_UNAVAILABLE, ReplaySafety.SAFE_TO_REPLAY),
        (None, FailureCategory.DESTINATION_UNAVAILABLE, ReplaySafety.SAFE_TO_REPLAY),
        (418, FailureCategory.UNKNOWN, ReplaySafety.DO_NOT_REPLAY),
    ],
)
def test_fallback_classifier_maps_status_codes(
    status_code: int | None,
    expected_category: FailureCategory,
    expected_safety: ReplaySafety,
) -> None:
    fake_event = WebhookEvent(
        id=uuid.uuid4(),
        endpoint_id=uuid.uuid4(),
        correlation_id="corr-fb",
        event_type="ping",
        payload={},
    )
    attempt = DeliveryAttempt(
        event_id=fake_event.id,
        attempt_number=1,
        http_status_code=status_code,
        latency_ms=10,
        worker_id="w-1",
    )

    result = _build_fallback_diagnosis(
        event=fake_event,
        ordered_attempts=[attempt],
        reason="test",
    )
    assert result.failure_category == expected_category
    assert result.replay_safety == expected_safety
    assert result.degraded is True


async def test_diagnose_enforces_auth_idor_and_failed_status_guards(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, _, failed_ev = await _seed_failed_event(client, db_session, name="Triage A")
    t_b = await client.post("/api/v1/tenants", json={"name": "Triage B"})
    api_key_b = t_b.json()["api_key"]

    delivered_api_key, _, delivered_ev = await _seed_failed_event(
        client,
        db_session,
        name="Triage Delivered",
        status=EventStatus.DELIVERED,
    )

    assert (await client.post(f"/api/v1/dlq/{failed_ev.id}/diagnose")).status_code == 401
    assert (
        await client.post(
            f"/api/v1/dlq/{failed_ev.id}/diagnose",
            headers={"Authorization": f"Bearer {api_key_b}"},
        )
    ).status_code == 404
    assert (
        await client.post(
            f"/api/v1/dlq/{delivered_ev.id}/diagnose",
            headers={"Authorization": f"Bearer {delivered_api_key}"},
        )
    ).status_code == 409


async def test_call_gemini_triage_parses_sdk_output_and_closes_client(
    mocker: MockerFixture,
) -> None:
    parsed_output = GeminiDiagnosisOutput(
        failure_category=FailureCategory.PAYLOAD_OR_SCHEMA_ERROR,
        replay_safety=ReplaySafety.FIX_PAYLOAD_FIRST,
        root_cause="Missing required invoice_id field.",
        suggested_fix="Add invoice_id before replaying.",
    )
    aclose_mock = mocker.AsyncMock()
    gen_mock = mocker.AsyncMock(
        side_effect=[
            SimpleNamespace(parsed=parsed_output, text=None),
            SimpleNamespace(parsed=None, text=parsed_output.model_dump_json()),
            SimpleNamespace(parsed=None, text=""),
        ]
    )
    fake_client = SimpleNamespace(
        aio=SimpleNamespace(
            models=SimpleNamespace(generate_content=gen_mock),
            aclose=aclose_mock,
        )
    )
    mocker.patch("app.services.ai_triage_service.genai.Client", return_value=fake_client)

    res_1 = await _call_gemini_triage(
        {"event_type": "test"},
        api_key="AIzaTest",
        model_name="gemini-2.5-flash",
        timeout_seconds=5.0,
    )
    res_2 = await _call_gemini_triage(
        {"event_type": "test"},
        api_key="AIzaTest",
        model_name="gemini-2.5-flash",
        timeout_seconds=5.0,
    )
    with pytest.raises(ValueError, match="empty response"):
        await _call_gemini_triage(
            {"event_type": "test"},
            api_key="AIzaTest",
            model_name="gemini-2.5-flash",
            timeout_seconds=5.0,
        )

    assert res_1 == parsed_output
    assert res_2 == parsed_output
    assert aclose_mock.await_count == 3