import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.models import FailureCategory, ReplaySafety


class GeminiDiagnosisOutput(BaseModel):
    """Strict structured JSON schema enforced on Gemini LLM responses."""

    failure_category: FailureCategory = Field(
        description="Primary root-cause category based on HTTP status codes and errors."
    )
    replay_safety: ReplaySafety = Field(
        description="Whether the operator can safely replay as-is or must fix config/payload first."
    )
    root_cause: str = Field(
        min_length=1,
        max_length=1000,
        description="Concise plain-English explanation of why delivery attempts failed.",
    )
    suggested_fix: str = Field(
        min_length=1,
        max_length=1000,
        description="Concrete next step for the engineer before or after replaying.",
    )


class AIDiagnosisResponse(BaseModel):
    """HTTP response returned by POST /api/v1/dlq/{event_id}/diagnose."""

    event_id: uuid.UUID
    failure_category: FailureCategory
    replay_safety: ReplaySafety
    root_cause: str
    suggested_fix: str
    model_name: str
    cached: bool
    degraded: bool
    diagnosed_at: datetime