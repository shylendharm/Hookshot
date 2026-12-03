from collections.abc import Generator

import pytest
from cryptography.fernet import Fernet

from app.core.config import get_settings
from app.core.security import (
    API_KEY_PREFIX,
    SIGNING_SECRET_PREFIX,
    decrypt_secret,
    encrypt_secret,
    generate_api_key,
    generate_signing_secret,
    hash_api_key,
    verify_api_key,
)


@pytest.fixture(autouse=True)
def isolated_encryption_env(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[None, None, None]:
    """Use a fresh per-test Fernet key without touching the developer .env."""
    test_key = Fernet.generate_key().decode("utf-8")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@localhost:5432/db")
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setenv("ENCRYPTION_KEY", test_key)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_hash_api_key_is_deterministic_sha256_hex() -> None:
    digest_1 = hash_api_key("hk_live_sample_key")
    digest_2 = hash_api_key("hk_live_sample_key")

    assert digest_1 == digest_2
    assert len(digest_1) == 64


def test_hash_api_key_rejects_empty_string() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        hash_api_key("")


def test_verify_api_key_checks_match_and_empty_inputs() -> None:
    raw_key, _, key_hash = generate_api_key()

    assert verify_api_key(raw_key, key_hash) is True
    assert verify_api_key(raw_key + "x", key_hash) is False
    assert verify_api_key("", key_hash) is False
    assert verify_api_key(raw_key, "") is False


def test_generate_api_key_format_and_uniqueness() -> None:
    raw_1, prefix_1, hash_1 = generate_api_key()
    raw_2, _, hash_2 = generate_api_key()

    assert raw_1.startswith(API_KEY_PREFIX)
    assert prefix_1 == raw_1[:12]
    assert len(prefix_1) <= 16
    assert len(hash_1) == 64
    assert raw_1 != raw_2
    assert hash_1 != hash_2


def test_generate_signing_secret_format_and_uniqueness() -> None:
    secret_1 = generate_signing_secret()
    secret_2 = generate_signing_secret()

    assert secret_1.startswith(SIGNING_SECRET_PREFIX)
    assert len(secret_1) > 20
    assert secret_1 != secret_2


def test_encrypt_and_decrypt_round_trip_and_random_iv() -> None:
    secret = generate_signing_secret()
    cipher_1 = encrypt_secret(secret)
    cipher_2 = encrypt_secret(secret)

    assert cipher_1 != secret
    assert cipher_1 != cipher_2
    assert decrypt_secret(cipher_1) == secret
    assert decrypt_secret(cipher_2) == secret


def test_encrypt_and_decrypt_reject_empty_inputs() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        encrypt_secret("")
    with pytest.raises(ValueError, match="must not be empty"):
        decrypt_secret("")


def test_decrypt_rejects_tampered_ciphertext() -> None:
    cipher = encrypt_secret("whsec_super_secret")
    mid = len(cipher) // 2
    flipped_char = "A" if cipher[mid] != "A" else "B"
    tampered = cipher[:mid] + flipped_char + cipher[mid + 1 :]

    with pytest.raises(ValueError, match="Invalid or corrupted"):
        decrypt_secret(tampered)


def test_decrypt_rejects_wrong_master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    cipher = encrypt_secret("whsec_super_secret")

    other_key = Fernet.generate_key().decode("utf-8")
    monkeypatch.setenv("ENCRYPTION_KEY", other_key)
    get_settings.cache_clear()

    with pytest.raises(ValueError, match="Invalid or corrupted"):
        decrypt_secret(cipher)