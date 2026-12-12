from prometheus_client import (
    CONTENT_TYPE_LATEST,
    REGISTRY,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

DELIVERY_LATENCY_BUCKETS = (0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)

INGEST_EVENTS_TOTAL = Counter(
    "hookshot_events_ingested_total",
    "Total incoming webhook requests handled at ingestion",
    ["source", "outcome"],
)

DELIVERIES_TOTAL = Counter(
    "hookshot_deliveries_total",
    "Total outbound webhook delivery evaluations by outcome and status class",
    ["outcome", "status_class"],
)

DELIVERY_DURATION_SECONDS = Histogram(
    "hookshot_delivery_duration_seconds",
    "Outbound HTTP webhook delivery latency distribution in seconds",
    buckets=DELIVERY_LATENCY_BUCKETS,
)

IN_FLIGHT_DELIVERIES = Gauge(
    "hookshot_in_flight_deliveries",
    "Number of outbound webhook HTTP deliveries currently in progress",
)

CIRCUIT_TRIPS_TOTAL = Counter(
    "hookshot_circuit_trips_total",
    "Total times an endpoint circuit breaker tripped to OPEN",
)

AI_DIAGNOSES_TOTAL = Counter(
    "hookshot_ai_diagnoses_total",
    "Total DLQ AI triage operations by execution mode",
    ["mode"],
)


def classify_delivery_status(
    *,
    http_status_code: int | None,
    error_message: str | None,
) -> str:
    """Map raw HTTP code or transport error into a low-cardinality Prometheus label."""
    if http_status_code is not None:
        if 200 <= http_status_code < 300:
            return "2xx"
        if http_status_code == 429:
            return "429"
        if 400 <= http_status_code < 500:
            return "4xx"
        if http_status_code >= 500:
            return "5xx"
        return "other"

    if error_message:
        lowered = error_message.lower()
        if "ssrf" in lowered:
            return "ssrf"
        if "timed out" in lowered:
            return "timeout"
        return "network"

    return "unknown"


def record_ingest_metric(*, source: str, outcome: str) -> None:
    """Increment ingestion counter for bounded source and outcome enums."""
    INGEST_EVENTS_TOTAL.labels(source=source, outcome=outcome).inc()


def record_delivery_outcome(
    *,
    outcome: str,
    status_class: str,
    latency_seconds: float | None = None,
) -> None:
    """Record delivery outcome counter and optional HTTP duration observation."""
    DELIVERIES_TOTAL.labels(outcome=outcome, status_class=status_class).inc()
    if latency_seconds is not None:
        DELIVERY_DURATION_SECONDS.observe(max(0.0, latency_seconds))


def record_circuit_trip() -> None:
    """Increment counter when an endpoint circuit breaker transitions to OPEN."""
    CIRCUIT_TRIPS_TOTAL.inc()


def record_ai_diagnosis_metric(*, mode: str) -> None:
    """Increment AI triage counter for mode ('gemini', 'cached', or 'fallback')."""
    AI_DIAGNOSES_TOTAL.labels(mode=mode).inc()


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Serialize all registered Prometheus metrics into text exposition format."""
    return generate_latest(REGISTRY), CONTENT_TYPE_LATEST