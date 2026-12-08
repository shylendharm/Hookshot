import pytest

from app.core.signing import (
    build_signature_header,
    compute_signature,
    parse_signature_header,
    verify_webhook_signature,
)


def test_build_and_verify_signature_happy_path() -> None:
    secret = "whsec_live_test_secret"
    body = b'{"event":"invoice.paid","amount":1250}'

    # Default current wall-clock timestamp
    live_header = build_signature_header(secret=secret, body=body)
    assert verify_webhook_signature(
        secret=secret,
        body=body,
        signature_header=live_header,
    )

    # Exact 300-second boundary should still pass
    fixed_header = build_signature_header(secret=secret, body=body, timestamp=1000)
    assert verify_webhook_signature(
        secret=secret,
        body=body,
        signature_header=fixed_header,
        tolerance_seconds=300,
        current_timestamp=1300,
    )


def test_verify_rejects_tampered_body_wrong_secret_and_modified_timestamp() -> None:
    secret = "whsec_secret_a"
    body = b'{"order_id":42,"paid":true}'
    header = build_signature_header(secret=secret, body=body, timestamp=1000)

    assert not verify_webhook_signature(
        secret=secret,
        body=b'{"order_id":42,"paid":false}',
        signature_header=header,
        current_timestamp=1010,
    )
    assert not verify_webhook_signature(
        secret="whsec_wrong_secret",
        body=body,
        signature_header=header,
        current_timestamp=1010,
    )

    # Attacker tries to reuse old v1 signature with a newer timestamp
    _, sigs = parse_signature_header(header)
    forged_header = f"t=1050,v1={sigs[0]}"
    assert not verify_webhook_signature(
        secret=secret,
        body=body,
        signature_header=forged_header,
        current_timestamp=1055,
    )


@pytest.mark.parametrize("current_ts", [1301, 699])
def test_verify_rejects_outside_replay_window(current_ts: int) -> None:
    secret = "whsec_replay"
    body = b'{"ok":true}'
    header = build_signature_header(secret=secret, body=body, timestamp=1000)

    assert not verify_webhook_signature(
        secret=secret,
        body=body,
        signature_header=header,
        tolerance_seconds=300,
        current_timestamp=current_ts,
    )


def test_verify_supports_multiple_v1_signatures_for_secret_rotation() -> None:
    body = b'{"rotated":true}'
    old_sig = compute_signature("whsec_old", 2000, body)
    new_sig = compute_signature("whsec_new", 2000, body)
    rotated_header = f"t=2000, v1={old_sig}, v1={new_sig}"

    assert verify_webhook_signature(
        secret="whsec_new",
        body=body,
        signature_header=rotated_header,
        current_timestamp=2010,
    )


@pytest.mark.parametrize(
    "bad_header",
    [
        "",
        "   ",
        "invalid_segment_without_equals",
        "t=notanint,v1=abcdef",
        "t=-10,v1=abcdef",
        "v1=abcdef",
        "t=1000",
        "t=1000,v1=",
    ],
)
def test_malformed_headers_rejected_cleanly(bad_header: str) -> None:
    with pytest.raises(ValueError):
        parse_signature_header(bad_header)

    assert not verify_webhook_signature(
        secret="whsec_any",
        body=b"{}",
        signature_header=bad_header,
        current_timestamp=1000,
    )


def test_signing_helpers_reject_invalid_arguments() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        compute_signature("", 1000, b"{}")
    with pytest.raises(ValueError, match="non-negative"):
        compute_signature("whsec_ok", -1, b"{}")
    with pytest.raises(ValueError, match="must not be empty"):
        verify_webhook_signature(secret="", body=b"{}", signature_header="t=1,v1=a")
    with pytest.raises(ValueError, match="non-negative"):
        verify_webhook_signature(
            secret="whsec_ok",
            body=b"{}",
            signature_header="t=1,v1=a",
            tolerance_seconds=-1,
        )

def test_build_signature_header_supports_dual_secret_rotation() -> None:
    body = b'{"event":"invoice.paid"}'
    header = build_signature_header(
        secret="whsec_new_key",
        previous_secret="whsec_old_key",
        body=body,
        timestamp=3000,
    )

    assert verify_webhook_signature(
        secret="whsec_new_key",
        body=body,
        signature_header=header,
        current_timestamp=3010,
    )
    assert verify_webhook_signature(
        secret="whsec_old_key",
        body=body,
        signature_header=header,
        current_timestamp=3010,
    )
    assert not verify_webhook_signature(
        secret="whsec_unrelated",
        body=body,
        signature_header=header,
        current_timestamp=3010,
    )