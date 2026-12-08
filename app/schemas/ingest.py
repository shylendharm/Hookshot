import json
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.models import EventStatus

MAX_PAYLOAD_BYTES = 262_144  # 256 KB
MAX_CUSTOM_HEADERS = 20


class IngestEventRequest(BaseModel):
    """Incoming webhook event accepted for durable queuing and delivery."""

    event_type: str = Field(min_length=1, max_length=128)
    payload: dict[str, Any]
    ordering_key: str | None = Field(default=None, max_length=255)
    headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("event_type")
    @classmethod
    def validate_event_type(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("event_type must not be blank")
        return cleaned

    @field_validator("ordering_key")
    @classmethod
    def validate_ordering_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("ordering_key must not be blank when provided")
        return cleaned

    @field_validator("payload")
    @classmethod
    def validate_payload_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        serialized_bytes = len(json.dumps(value, separators=(",", ":")).encode("utf-8"))
        if serialized_bytes > MAX_PAYLOAD_BYTES:
            raise ValueError(f"payload exceeds maximum size of {MAX_PAYLOAD_BYTES} bytes")
        return value

    @field_validator("headers")
    @classmethod
    def validate_headers(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > MAX_CUSTOM_HEADERS:
            raise ValueError(f"headers cannot exceed {MAX_CUSTOM_HEADERS} entries")

        sanitized: dict[str, str] = {}
        for raw_key, raw_val in value.items():
            key = raw_key.strip()
            val = raw_val.strip()
            if not key or len(key) > 64:
                raise ValueError("header names must be between 1 and 64 characters")
            if len(val) > 1024:
                raise ValueError("header values must not exceed 1024 characters")
            if any(ch in key or ch in val for ch in ("\r", "\n")):
                raise ValueError("header names and values must not contain newlines")
            lower_key = key.lower()
            if lower_key.startswith("x-hookshot-") or lower_key == "x-correlation-id":
                raise ValueError(f"header '{key}' is reserved by Hookshot")
            sanitized[key] = val
        return sanitized


class IngestEventResponse(BaseModel):
    """202 Accepted acknowledgment returned after durable commit or filter."""

    event_id: uuid.UUID | None = None
    endpoint_id: uuid.UUID
    correlation_id: str
    status: EventStatus | None = None
    deduplicated: bool = False
    filtered: bool = False
    created_at: datetime | None = None