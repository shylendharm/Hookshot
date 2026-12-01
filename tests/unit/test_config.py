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