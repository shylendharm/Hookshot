import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from app.core.config import Settings


def test_settings_accepts_valid_configuration() -> None:
    valid_key = Fernet.generate_key().decode("utf-8")
    settings = Settings(
        _env_file=None,
        DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/hookshot",
        REDIS_URL="redis://localhost:6379/0",
        ENCRYPTION_KEY=valid_key,
    )

    assert settings.APP_NAME == "Hookshot"
    assert settings.DB_POOL_SIZE == 10


def test_settings_rejects_sync_database_url() -> None:
    valid_key = Fernet.generate_key().decode("utf-8")
    with pytest.raises(ValidationError, match="postgresql\\+asyncpg://"):
        Settings(
            _env_file=None,
            DATABASE_URL="postgresql://user:pass@localhost:5432/hookshot",
            REDIS_URL="redis://localhost:6379/0",
            ENCRYPTION_KEY=valid_key,
        )


def test_settings_rejects_invalid_encryption_key() -> None:
    with pytest.raises(ValidationError, match="Fernet"):
        Settings(
            _env_file=None,
            DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/hookshot",
            REDIS_URL="redis://localhost:6379/0",
            ENCRYPTION_KEY="not-a-valid-key",
        )



@pytest.mark.parametrize(
    ("raw_gemini_key", "expected_key"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ("  AIzaFakeKey123  ", "AIzaFakeKey123"),
    ],
)
def test_settings_normalizes_optional_gemini_key(
    raw_gemini_key: str | None,
    expected_key: str | None,
) -> None:
    valid_key = Fernet.generate_key().decode()
    settings = Settings(
        _env_file=None,
        DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/hookshot",
        REDIS_URL="redis://localhost:6379/0",
        ENCRYPTION_KEY=valid_key,
        GEMINI_API_KEY=raw_gemini_key,
    )

    assert settings.GEMINI_API_KEY == expected_key
    assert settings.GEMINI_MODEL == "gemini-3.5-flash-lite"
    assert settings.GEMINI_TIMEOUT_SECONDS == 10.0


@pytest.mark.parametrize("bad_timeout", [0.0, -1.0, 61.0])
def test_settings_rejects_out_of_bounds_gemini_timeout(bad_timeout: float) -> None:
    valid_key = Fernet.generate_key().decode()
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/hookshot",
            REDIS_URL="redis://localhost:6379/0",
            ENCRYPTION_KEY=valid_key,
            GEMINI_TIMEOUT_SECONDS=bad_timeout,
        )