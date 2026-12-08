import hashlib
import hmac
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

ProviderName = Literal["github", "razorpay"]


@dataclass(frozen=True, slots=True)
class NormalizedProviderWebhook:
    """Provider-agnostic event metadata ready for Hookshot's ingest service."""

    event_type: str
    idempotency_key: str | None
    headers: dict[str, str]


@dataclass(frozen=True, slots=True)
class ProviderAdapter:
    """Registry entry binding signature verification and metadata extraction."""

    name: ProviderName
    signature_header: str
    verify_signature: Callable[..., bool]
    extract_metadata: Callable[
        [Mapping[str, str], dict[str, Any]],
        NormalizedProviderWebhook,
    ]


def compute_raw_hmac_sha256(secret: str, raw_body: bytes) -> str:
    """Compute a lowercase hex HMAC-SHA256 digest over raw request bytes."""
    if not secret:
        raise ValueError("Signing secret must not be empty")
    return hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()


def verify_raw_hmac_sha256(
    *,
    secret: str,
    raw_body: bytes,
    signature_hex: str | None,
) -> bool:
    """Verify a raw 64-char hex HMAC-SHA256 signature in constant time."""
    if not secret or not signature_hex:
        return False

    cleaned = signature_hex.strip().lower()
    if len(cleaned) != 64:
        return False

    expected = compute_raw_hmac_sha256(secret, raw_body)
    return hmac.compare_digest(cleaned, expected)


def verify_github_signature(
    *,
    secret: str,
    raw_body: bytes,
    signature_header: str | None,
) -> bool:
    """Verify GitHub's 'X-Hub-Signature-256: sha256=<hex>' header."""
    if not signature_header:
        return False

    cleaned = signature_header.strip()
    if not cleaned.lower().startswith("sha256="):
        return False

    return verify_raw_hmac_sha256(
        secret=secret,
        raw_body=raw_body,
        signature_hex=cleaned[7:],
    )


def verify_razorpay_signature(
    *,
    secret: str,
    raw_body: bytes,
    signature_header: str | None,
) -> bool:
    """Verify Razorpay's raw hex 'X-Razorpay-Signature' header."""
    return verify_raw_hmac_sha256(
        secret=secret,
        raw_body=raw_body,
        signature_hex=signature_header,
    )


def _get_header_ci(headers: Mapping[str, str], target: str) -> str | None:
    """Case-insensitive header lookup across both Starlette Headers and plain dicts."""
    target_lower = target.lower()
    for key, value in headers.items():
        if key.lower() == target_lower:
            return value
    return None


def _extract_github_metadata(
    headers: Mapping[str, str],
    body: dict[str, Any],
) -> NormalizedProviderWebhook:
    """Extract GitHub event type and delivery ID from standard webhook headers."""
    del body
    raw_event = (_get_header_ci(headers, "X-GitHub-Event") or "").strip()
    if not raw_event:
        raise ValueError("Missing X-GitHub-Event header")

    delivery_id = (_get_header_ci(headers, "X-GitHub-Delivery") or "").strip() or None
    forwarded_headers = {
        "X-Webhook-Provider": "github",
        "X-GitHub-Event": raw_event,
    }
    if delivery_id is not None:
        forwarded_headers["X-GitHub-Delivery"] = delivery_id

    return NormalizedProviderWebhook(
        event_type=f"github.{raw_event}",
        idempotency_key=delivery_id,
        headers=forwarded_headers,
    )


def _extract_razorpay_metadata(
    headers: Mapping[str, str],
    body: dict[str, Any],
) -> NormalizedProviderWebhook:
    """Extract Razorpay event name from body['event'] and optional event ID header."""
    raw_event = body.get("event")
    if not isinstance(raw_event, str) or not raw_event.strip():
        raise ValueError("Razorpay payload must include a non-empty string 'event' field")

    event_id = (_get_header_ci(headers, "X-Razorpay-Event-Id") or "").strip() or None
    forwarded_headers = {"X-Webhook-Provider": "razorpay"}
    if event_id is not None:
        forwarded_headers["X-Razorpay-Event-Id"] = event_id

    return NormalizedProviderWebhook(
        event_type=raw_event.strip(),
        idempotency_key=event_id,
        headers=forwarded_headers,
    )


PROVIDER_ADAPTERS: dict[ProviderName, ProviderAdapter] = {
    "github": ProviderAdapter(
        name="github",
        signature_header="X-Hub-Signature-256",
        verify_signature=verify_github_signature,
        extract_metadata=_extract_github_metadata,
    ),
    "razorpay": ProviderAdapter(
        name="razorpay",
        signature_header="X-Razorpay-Signature",
        verify_signature=verify_razorpay_signature,
        extract_metadata=_extract_razorpay_metadata,
    ),
}