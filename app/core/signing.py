import hashlib
import hmac
import time

SIGNATURE_HEADER = "X-Hookshot-Signature"
DEFAULT_TOLERANCE_SECONDS = 300


def compute_signature(secret: str, timestamp: int, body: bytes) -> str:
    """Compute hex HMAC-SHA256 over '<timestamp>.<raw_body_bytes>'."""
    if not secret:
        raise ValueError("Signing secret must not be empty")
    if timestamp < 0:
        raise ValueError("Timestamp must be non-negative")

    signed_payload = f"{timestamp}.".encode() + body
    return hmac.new(
        secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()


def build_signature_header(
    *,
    secret: str,
    body: bytes,
    timestamp: int | None = None,
    previous_secret: str | None = None,
) -> str:
    """Build an X-Hookshot-Signature header formatted as 't=<ts>,v1=<hex>[,v1=<old>]'."""
    ts = int(time.time()) if timestamp is None else timestamp
    signatures = [compute_signature(secret, ts, body)]
    if previous_secret and previous_secret != secret:
        signatures.append(compute_signature(previous_secret, ts, body))
    sig_parts = ",".join(f"v1={sig}" for sig in signatures)
    return f"t={ts},{sig_parts}"


def parse_signature_header(header_value: str) -> tuple[int, list[str]]:
    """Extract Unix timestamp and v1 signatures from 't=...,v1=...' header."""
    if not header_value or not header_value.strip():
        raise ValueError("Signature header must not be empty")

    timestamp: int | None = None
    v1_signatures: list[str] = []

    for part in header_value.split(","):
        item = part.strip()
        if "=" not in item:
            raise ValueError("Malformed signature header segment")
        key, value = item.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError as exc:
                raise ValueError("Invalid timestamp in signature header") from exc
            if timestamp < 0:
                raise ValueError("Timestamp must be non-negative")
        elif key == "v1" and value:
            v1_signatures.append(value)

    if timestamp is None or not v1_signatures:
        raise ValueError("Signature header must contain both 't' and 'v1'")

    return timestamp, v1_signatures


def verify_webhook_signature(
    *,
    secret: str,
    body: bytes,
    signature_header: str,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
    current_timestamp: int | None = None,
) -> bool:
    """Verify HMAC-SHA256 signature and enforce replay-attack timestamp tolerance."""
    if not secret:
        raise ValueError("Signing secret must not be empty")
    if tolerance_seconds < 0:
        raise ValueError("tolerance_seconds must be non-negative")

    try:
        timestamp, candidates = parse_signature_header(signature_header)
    except ValueError:
        return False

    now_ts = int(time.time()) if current_timestamp is None else current_timestamp
    if abs(now_ts - timestamp) > tolerance_seconds:
        return False

    expected = compute_signature(secret, timestamp, body)
    return any(hmac.compare_digest(candidate, expected) for candidate in candidates)