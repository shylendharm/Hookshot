from app.core.redactor import REDACTED_VALUE, redact_mapping, redact_text, redact_value


def test_redact_mapping_scrubs_sensitive_headers_and_keys_case_insensitively() -> None:
    raw = {
        "Authorization": "Bearer super_secret_abc",
        "X-Hookshot-Signature": "t=1700000000,v1=abcdef123456",
        "X-API-Key": "secret-key",
        "Cookie": "session=xyz",
        "X-Hub-Signature-256": "sha256=deadbeef",
        "X-Razorpay-Signature": "rzp_sig",
        "Content-Type": "application/json",
        "X-Correlation-ID": "550e8400-e29b-41d4-a716-446655440000",
    }

    redacted = redact_mapping(raw)

    for key in (
        "Authorization",
        "X-Hookshot-Signature",
        "X-API-Key",
        "Cookie",
        "X-Hub-Signature-256",
        "X-Razorpay-Signature",
    ):
        assert redacted[key] == REDACTED_VALUE

    assert redacted["Content-Type"] == "application/json"
    assert redacted["X-Correlation-ID"] == "550e8400-e29b-41d4-a716-446655440000"
    assert raw["Authorization"] == "Bearer super_secret_abc"


def test_redact_mapping_handles_none_empty_and_nested_lists() -> None:
    assert redact_mapping(None) == {}
    assert redact_mapping({}) == {}

    nested = {
        "order": {
            "id": 99,
            "items": [
                {"sku": "A1", "user_email": "alice@example.com"},
                "Sent receipt to bob@example.org",
            ],
        }
    }
    redacted = redact_mapping(nested)

    assert redacted["order"]["id"] == 99
    assert redacted["order"]["items"][0]["user_email"] == REDACTED_VALUE
    assert redacted["order"]["items"][1] == "Sent receipt to [REDACTED_EMAIL]"
    assert nested["order"]["items"][0]["user_email"] == "alice@example.com"


def test_redact_text_scrubs_tokens_jwts_keys_emails_and_cards() -> None:
    assert redact_text(None) is None
    assert redact_text("") == ""

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abc123signature99"
    raw_log = (
        f"Auth failed: Bearer tok_12345 Basic YWRtaW46cGFzcw== "
        f"jwt={jwt} hk_live_abc12345 whsec_xyz98765 AIzaSyD1234567890abcdef12345 "
        f"user=dev@hookshot.dev card=4111-1111-1111-1234 raw=4111222233334444"
    )
    cleaned = redact_text(raw_log)
    assert cleaned is not None

    for leaked in (
        "tok_12345",
        "YWRtaW46cGFzcw==",
        jwt,
        "hk_live_abc12345",
        "whsec_xyz98765",
        "AIzaSyD1234567890abcdef12345",
        "dev@hookshot.dev",
        "4111-1111-1111-1234",
        "4111222233334444",
    ):
        assert leaked not in cleaned

    assert "[REDACTED_TOKEN]" in cleaned
    assert "[REDACTED_JWT]" in cleaned
    assert "[REDACTED_KEY]" in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED_CARD]" in cleaned


def test_redact_text_preserves_timestamps_uuids_and_truncates() -> None:
    msg = "Event 550e8400-e29b-41d4-a716-446655440000 at ts=1700000000123 failed 503"
    assert redact_text(msg) == msg

    long_msg = "error " * 400
    truncated = redact_text(long_msg, max_chars=50)
    assert truncated is not None
    assert truncated.endswith("...[TRUNCATED]")
    assert len(truncated) == 50 + len("...[TRUNCATED]")


def test_redact_value_enforces_max_depth_limit() -> None:
    deep: dict[str, object] = {"leaf": "ok"}
    for _ in range(15):
        deep = {"child": deep}

    redacted = redact_value(deep)
    cursor: object = redacted
    for _ in range(12):
        assert isinstance(cursor, dict)
        cursor = cursor["child"]
    assert cursor == "[REDACTED_DEPTH_LIMIT]"