from pydantic import BaseModel

from app.schemas.ai_triage import AIDiagnosisResponse
from app.schemas.dlq import DLQEventDetailResponse, DLQEventSummary


class EventListResponse(BaseModel):
    """Paginated list of webhook events across all statuses for a tenant."""

    items: list[DLQEventSummary]
    total: int
    limit: int
    offset: int


class EventDetailResponse(DLQEventDetailResponse):
    """Full event inspection view including attempts and optional cached AI diagnosis."""

    ai_diagnosis: AIDiagnosisResponse | None = None


class TenantMetricsResponse(BaseModel):
    """Aggregated endpoint and event delivery counts for the authenticated tenant."""

    total_endpoints: int
    active_endpoints: int
    total_events: int
    pending_events: int
    processing_events: int
    retrying_events: int
    delivered_events: int
    failed_events: int