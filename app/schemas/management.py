import ipaddress
import uuid
from datetime import datetime
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.config import get_settings
from app.core.subscriptions import normalize_subscribed_events
from app.services.circuit_breaker import CircuitState


def validate_webhook_url(raw_url: str) -> str:
    """Validate scheme, host, length, and SSRF safety for a webhook target URL."""
    url = raw_url.strip()
    if not url or len(url) > 2048:
        raise ValueError("URL must be between 1 and 2048 characters")

    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise ValueError("URL must be a valid http or https URL with a hostname")

    hostname = parsed.hostname.lower()
    if hostname == "metadata.google.internal":
        raise ValueError("Cloud metadata hosts are forbidden")

    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        ip_obj = None

    if ip_obj is not None and ip_obj.is_link_local:
        raise ValueError("Link-local / metadata IP addresses are forbidden")

    if get_settings().APP_ENV == "production":
        if parsed.scheme != "https":
            raise ValueError("Production webhook URLs must use https")
        if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".internal"):
            raise ValueError("Private or localhost URLs are forbidden in production")
        if ip_obj is not None and (
            ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast
        ):
            raise ValueError("Private or loopback IP addresses are forbidden in production")

    return url


class TenantCreateRequest(BaseModel):
    """Payload to provision a new tenant."""

    name: str = Field(min_length=1, max_length=255)

    @field_validator("name")
    @classmethod
    def strip_non_empty_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Tenant name must not be blank")
        return cleaned


class TenantResponse(BaseModel):
    """Public tenant representation (never exposes api_key_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    api_key_prefix: str
    is_active: bool
    created_at: datetime


class TenantCreateResponse(TenantResponse):
    """Returned once on tenant creation with the plaintext API key."""

    api_key: str


class EndpointCreateRequest(BaseModel):
    """Payload to register a new outbound webhook endpoint."""

    url: str
    rate_limit_per_sec: int = Field(default=50, ge=1, le=10000)
    timeout_ms: int = Field(default=5000, ge=100, le=30000)
    subscribed_events: list[str] = Field(default_factory=list)

    @field_validator("url")
    @classmethod
    def check_url(cls, value: str) -> str:
        return validate_webhook_url(value)

    @field_validator("subscribed_events")
    @classmethod
    def check_subscribed_events(cls, value: list[str]) -> list[str]:
        return normalize_subscribed_events(value)


class EndpointUpdateRequest(BaseModel):
    """Partial update payload for modifying or pausing an endpoint."""

    url: str | None = None
    rate_limit_per_sec: int | None = Field(default=None, ge=1, le=10000)
    timeout_ms: int | None = Field(default=None, ge=100, le=30000)
    is_active: bool | None = None
    subscribed_events: list[str] | None = None

    @field_validator("url")
    @classmethod
    def check_optional_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_webhook_url(value)

    @field_validator("subscribed_events")
    @classmethod
    def check_optional_subscribed_events(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return normalize_subscribed_events(value)


class EndpointResponse(BaseModel):
    """Public endpoint representation (never exposes encrypted signing secrets)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: uuid.UUID
    url: str
    rate_limit_per_sec: int
    timeout_ms: int
    is_active: bool
    subscribed_events: list[str]
    secret_grace_until: datetime | None = None
    created_at: datetime
    updated_at: datetime


class EndpointCreateResponse(EndpointResponse):
    """Returned once on endpoint creation with the plaintext HMAC signing secret."""

    signing_secret: str


class SecretRotateRequest(BaseModel):
    """Optional grace window when rotating an endpoint signing secret."""

    grace_period_seconds: int = Field(default=86400, ge=0, le=604800)


class SecretRotateResponse(BaseModel):
    """Returned once on secret rotation with the new plaintext secret."""

    endpoint_id: uuid.UUID
    signing_secret: str
    secret_grace_until: datetime | None = None

class CircuitStatusResponse(BaseModel):
    """Live Redis circuit breaker snapshot for an owned endpoint."""

    endpoint_id: uuid.UUID
    state: CircuitState
    failures: int
    opened_until_ms: int
    probe_inflight: bool
    redis_available: bool = True