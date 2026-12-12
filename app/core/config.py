from functools import lru_cache
from typing import Literal

from cryptography.fernet import Fernet
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded from environment variables and .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "Hookshot"
    APP_ENV: Literal["development", "staging", "production", "test"] = "development"
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    RUN_EMBEDDED_WORKER: bool = False

    DATABASE_URL: str
    DB_POOL_SIZE: int = Field(default=10, ge=1, le=100)
    DB_MAX_OVERFLOW: int = Field(default=20, ge=0, le=100)

    REDIS_URL: str

    ENCRYPTION_KEY: str

    GEMINI_API_KEY: str | None = None
    GEMINI_MODEL: str ="gemini-3.5-flash-lite"
    GEMINI_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0.0, le=60.0)

    @field_validator("DATABASE_URL")
    @classmethod
    def validate_async_database_url(cls, value: str) -> str:
        if not value.startswith("postgresql+asyncpg://"):
            raise ValueError("DATABASE_URL must use the 'postgresql+asyncpg://' driver")
        return value

    @field_validator("ENCRYPTION_KEY")
    @classmethod
    def validate_fernet_key(cls, value: str) -> str:
        try:
            Fernet(value.encode("utf-8"))
        except Exception as exc:
            raise ValueError("ENCRYPTION_KEY must be a valid URL-safe base64 Fernet key") from exc
        return value

    @field_validator("GEMINI_API_KEY")
    @classmethod
    def normalize_optional_gemini_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned if cleaned else None


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings singleton to avoid re-reading .env on every call."""
    return Settings()