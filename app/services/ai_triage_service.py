import asyncio
import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException, status
from google import genai
from google.genai import types
from google.genai.errors import APIError
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import get_settings
from app.core.metrics import record_ai_diagnosis_metric
from app.core.redactor import redact_mapping, redact_text
from app.models import (
    AIDiagnosis,
    DeliveryAttempt,
    Endpoint,
    EventStatus,
    FailureCategory,
    ReplaySafety,
    WebhookEvent,
)
from app.schemas.ai_triage import AIDiagnosisResponse, GeminiDiagnosisOutput

logger = logging.getLogger(__name__)

_SYSTEM_INSTRUCTION = (
    "You are a Senior Site Reliability Engineer triaging failed webhook deliveries. "
    "Analyze the redacted webhook metadata, payload structure, and delivery attempt logs. "
    "Choose replay_safety strictly using these rules: "
    "FIX_ENDPOINT_CONFIG for 401/403 auth or HMAC signature mismatches and 404/3xx wrong URLs; "
    "FIX_PAYLOAD_FIRST for 400/422 payload or schema validation errors; "
    "SAFE_TO_REPLAY for 5xx upstream outages, 429 rate limits, timeouts, or network errors; "
    "DO_NOT_REPLAY for 410 Gone or permanently rejected events. "
    "Respond concisely with exact root cause and actionable fix."
)


def _sanitize_endpoint_target(url: str) -> str:
    """Strip query parameters and credentials from endpoint URLs before LLM calls."""
    parts = urlsplit(url)
    host = parts.hostname or "unknown-host"
    port_suffix = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port_suffix}{parts.path}"


def build_redacted_triage_context(
    *,
    event: WebhookEvent,
    endpoint: Endpoint,
    ordered_attempts: list[DeliveryAttempt],
) -> dict[str, Any]:
    """Assemble a strictly PII/secret-redacted diagnostic snapshot for LLM input."""
    redacted_payload = redact_mapping(event.payload)
    payload_preview = json.dumps(redacted_payload, default=str)
    if len(payload_preview) > 2000:
        payload_preview = payload_preview[:2000] + "...[TRUNCATED]"

    attempt_logs = [
        {
            "attempt_number": att.attempt_number,
            "http_status_code": att.http_status_code,
            "latency_ms": att.latency_ms,
            "response_body": redact_text(att.response_body, max_chars=500),
            "error_message": redact_text(att.error_message, max_chars=500),
        }
        for att in ordered_attempts
    ]

    return {
        "event_type": event.event_type,
        "attempt_count": event.attempt_count,
        "max_attempts": event.max_attempts,
        "target_endpoint": _sanitize_endpoint_target(endpoint.url),
        "endpoint_timeout_ms": endpoint.timeout_ms,
        "headers": redact_mapping(event.headers),
        "payload_preview": payload_preview,
        "attempts": attempt_logs,
    }


def _build_fallback_diagnosis(
    *,
    event: WebhookEvent,
    ordered_attempts: list[DeliveryAttempt],
    reason: str,
) -> AIDiagnosisResponse:
    """Produce a deterministic rule-based diagnosis when Gemini is unavailable."""
    latest = ordered_attempts[-1] if ordered_attempts else None
    code = latest.http_status_code if latest else None

    if code in (401, 403):
        category = FailureCategory.AUTH_OR_SIGNATURE_ERROR
        safety = ReplaySafety.FIX_ENDPOINT_CONFIG
        root_cause = f"Destination rejected delivery with HTTP {code} (fallback: {reason})."
        suggested_fix = "Verify endpoint signing secret or auth configuration, then replay."
    elif code in (400, 422):
        category = FailureCategory.PAYLOAD_OR_SCHEMA_ERROR
        safety = ReplaySafety.FIX_PAYLOAD_FIRST
        root_cause = f"Destination rejected payload with HTTP {code} (fallback: {reason})."
        suggested_fix = "Inspect payload schema compatibility with consumer before replaying."
    elif code == 404 or (code is not None and 300 <= code < 400):
        category = FailureCategory.ENDPOINT_MISCONFIGURATION
        safety = ReplaySafety.FIX_ENDPOINT_CONFIG
        root_cause = f"Destination returned HTTP {code} (fallback: {reason})."
        suggested_fix = "Verify the destination webhook URL path (no redirects), then replay."
    elif code == 429:
        category = FailureCategory.RATE_LIMITED_BY_DESTINATION
        safety = ReplaySafety.SAFE_TO_REPLAY
        root_cause = f"Destination rate-limited deliveries with HTTP 429 (fallback: {reason})."
        suggested_fix = "Lower endpoint rate_limit_per_sec via PATCH, then replay."
    elif code is None or code >= 500:
        detail = f"HTTP {code}" if code is not None else "network/timeout failure"
        category = FailureCategory.DESTINATION_UNAVAILABLE
        safety = ReplaySafety.SAFE_TO_REPLAY
        root_cause = f"Destination unavailable due to {detail} (fallback: {reason})."
        suggested_fix = "Confirm destination server health has recovered, then replay."
    else:
        category = FailureCategory.UNKNOWN
        safety = ReplaySafety.DO_NOT_REPLAY
        root_cause = f"Delivery failed with HTTP {code} (fallback: {reason})."
        suggested_fix = "Review delivery attempt logs manually before replaying."

    return AIDiagnosisResponse(
        event_id=event.id,
        failure_category=category,
        replay_safety=safety,
        root_cause=root_cause,
        suggested_fix=suggested_fix,
        model_name="rule-based-fallback",
        cached=False,
        degraded=True,
        diagnosed_at=datetime.now(UTC),
    )


async def _call_gemini_triage(
    context: dict[str, Any],
    *,
    api_key: str,
    model_name: str,
    timeout_seconds: float,
) -> GeminiDiagnosisOutput:
    """Invoke Gemini async API with strict Pydantic JSON schema and timeout."""
    prompt = (
        "Diagnose why this webhook failed all delivery attempts and entered the DLQ:\n"
        f"{json.dumps(context, indent=2)}"
    )
    client = genai.Client(api_key=api_key)
    try:
        response = await asyncio.wait_for(
            client.aio.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=_SYSTEM_INSTRUCTION,
                    temperature=0.1,
                    response_mime_type="application/json",
                    response_schema=GeminiDiagnosisOutput,
                ),
            ),
            timeout=timeout_seconds,
        )
    finally:
        await client.aio.aclose()

    if isinstance(response.parsed, GeminiDiagnosisOutput):
        return response.parsed
    if not response.text:
        raise ValueError("Gemini returned an empty response")
    return GeminiDiagnosisOutput.model_validate_json(response.text)


async def diagnose_dlq_event(
    *,
    db: AsyncSession,
    tenant_id: uuid.UUID,
    event_id: uuid.UUID,
    refresh: bool = False,
) -> AIDiagnosisResponse:
    """Return cached or freshly generated AI diagnosis for a FAILED DLQ event."""
    row = (
        await db.execute(
            select(WebhookEvent, Endpoint)
            .join(Endpoint, WebhookEvent.endpoint_id == Endpoint.id)
            .options(selectinload(WebhookEvent.attempts))
            .where(
                WebhookEvent.id == event_id,
                Endpoint.tenant_id == tenant_id,
            )
        )
    ).one_or_none()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Event not found",
        )

    event, endpoint = row
    if event.status != EventStatus.FAILED.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Only FAILED DLQ events can be diagnosed (current status: {event.status})",
        )

    if not refresh:
        cached = (
            await db.execute(
                select(AIDiagnosis).where(AIDiagnosis.event_id == event.id)
            )
        ).scalar_one_or_none()
        if cached is not None:
            record_ai_diagnosis_metric(mode="cached")
            return AIDiagnosisResponse(
                event_id=cached.event_id,
                failure_category=FailureCategory(cached.failure_category),
                replay_safety=ReplaySafety(cached.replay_safety),
                root_cause=cached.root_cause,
                suggested_fix=cached.suggested_fix,
                model_name=cached.model_name,
                cached=True,
                degraded=False,
                diagnosed_at=cached.updated_at,
            )

    ordered_attempts = sorted(event.attempts, key=lambda a: a.attempt_number)
    settings = get_settings()

    if settings.GEMINI_API_KEY is None:
        record_ai_diagnosis_metric(mode="fallback")
        return _build_fallback_diagnosis(
            event=event,
            ordered_attempts=ordered_attempts,
            reason="GEMINI_API_KEY not configured",
        )

    context = build_redacted_triage_context(
        event=event,
        endpoint=endpoint,
        ordered_attempts=ordered_attempts,
    )

    try:
        llm_output = await _call_gemini_triage(
            context,
            api_key=settings.GEMINI_API_KEY,
            model_name=settings.GEMINI_MODEL,
            timeout_seconds=settings.GEMINI_TIMEOUT_SECONDS,
        )
    except (APIError, httpx.HTTPError, TimeoutError, ValidationError, ValueError, OSError) as exc:
        logger.warning("Gemini DLQ triage degraded to fallback for %s: %s", event.id, exc)
        record_ai_diagnosis_metric(mode="fallback")
        return _build_fallback_diagnosis(
            event=event,
            ordered_attempts=ordered_attempts,
            reason=exc.__class__.__name__,
        )

    upsert_stmt = (
        pg_insert(AIDiagnosis)
        .values(
            id=uuid.uuid4(),
            event_id=event.id,
            failure_category=llm_output.failure_category.value,
            replay_safety=llm_output.replay_safety.value,
            root_cause=llm_output.root_cause,
            suggested_fix=llm_output.suggested_fix,
            model_name=settings.GEMINI_MODEL,
        )
        .on_conflict_do_update(
            index_elements=["event_id"],
            set_={
                "failure_category": llm_output.failure_category.value,
                "replay_safety": llm_output.replay_safety.value,
                "root_cause": llm_output.root_cause,
                "suggested_fix": llm_output.suggested_fix,
                "model_name": settings.GEMINI_MODEL,
                "updated_at": func.statement_timestamp(),
            },
        )
        .returning(AIDiagnosis.updated_at)
    )
    updated_at = (await db.execute(upsert_stmt)).scalar_one()
    await db.commit()
    record_ai_diagnosis_metric(mode="gemini")

    logger.info("Diagnosed DLQ event %s with model %s", event.id, settings.GEMINI_MODEL)
    return AIDiagnosisResponse(
        event_id=event.id,
        failure_category=llm_output.failure_category,
        replay_safety=llm_output.replay_safety,
        root_cause=llm_output.root_cause,
        suggested_fix=llm_output.suggested_fix,
        model_name=settings.GEMINI_MODEL,
        cached=False,
        degraded=False,
        diagnosed_at=updated_at,
    )