import re
from typing import Any

REDACTED_VALUE = "[REDACTED]"
_MAX_DEPTH = 12
_MAX_TEXT_CHARS = 1500

_SENSITIVE_KEY_TOKENS = (
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "api_key",
    "api-key",
    "apikey",
    "secret",
    "signature",
    "password",
    "passwd",
    "token",
    "credential",
    "private_key",
    "credit_card",
    "card_number",
    "cvv",
    "ssn",
    "email",
)

_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PREFIXED_KEY_RE = re.compile(
    r"\b(?:hk_live|whsec|sk_live|sk_test|rk_live|rk_test|ghp|github_pat|rzp_live|rzp_test)_[A-Za-z0-9_-]{6,}"
    r"|\bAIza[0-9A-Za-z_-]{20,}\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD_GROUPED_RE = re.compile(r"(?<!\d)(?:\d{4}[ -]){3}\d{1,7}(?!\d)")
_CARD_16_RE = re.compile(r"(?<!\d)\d{16}(?!\d)")


def _is_sensitive_key(key: str) -> bool:
    """Return True if a header or JSON field name typically holds secrets or PII."""
    normalized = key.strip().lower()
    return any(token in normalized for token in _SENSITIVE_KEY_TOKENS)


def redact_text(text: str | None, *, max_chars: int = _MAX_TEXT_CHARS) -> str | None:
    """Scrub inline secrets, tokens, emails, and cards from text and cap length."""
    if text is None:
        return None
    if not text:
        return ""

    scrubbed = _BEARER_RE.sub(lambda m: f"{m.group(1)} [REDACTED_TOKEN]", text)
    scrubbed = _JWT_RE.sub("[REDACTED_JWT]", scrubbed)
    scrubbed = _PREFIXED_KEY_RE.sub("[REDACTED_KEY]", scrubbed)
    scrubbed = _EMAIL_RE.sub("[REDACTED_EMAIL]", scrubbed)
    scrubbed = _CARD_GROUPED_RE.sub("[REDACTED_CARD]", scrubbed)
    scrubbed = _CARD_16_RE.sub("[REDACTED_CARD]", scrubbed)

    if len(scrubbed) > max_chars:
        return scrubbed[:max_chars] + "...[TRUNCATED]"
    return scrubbed


def redact_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively redact nested dicts, lists, and strings without mutating inputs."""
    if depth >= _MAX_DEPTH:
        return "[REDACTED_DEPTH_LIMIT]"

    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for raw_key, raw_val in value.items():
            key_str = str(raw_key)
            if _is_sensitive_key(key_str):
                result[key_str] = REDACTED_VALUE
            else:
                result[key_str] = redact_value(raw_val, depth=depth + 1)
        return result

    if isinstance(value, list):
        return [redact_value(item, depth=depth + 1) for item in value]

    if isinstance(value, str):
        return redact_text(value)

    return value


def redact_mapping(mapping: dict[str, Any] | None) -> dict[str, Any]:
    """Return a deeply redacted copy of a header or JSON payload dictionary."""
    if not mapping:
        return {}
    return redact_value(mapping, depth=0)