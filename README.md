# Hookshot

[![Hookshot CI](https://github.com/shylendharm/Hookshot/actions/workflows/ci.yml/badge.svg)](https://github.com/shylendharm/Hookshot/actions/workflows/ci.yml)

**Live Demo:** [https://hookshot-tkyr.onrender.com](https://hookshot-tkyr.onrender.com) *(hosted on Render free tier — cold starts after 15 minutes of inactivity take ~20–40 seconds on the first request)*

Hookshot is a multi-tenant **Webhook Reliability Gateway** built with Python, FastAPI, PostgreSQL 16, Redis 7, Nginx, Prometheus, and Google Gemini. It acts as an outbound delivery control plane between event producers (like GitHub, Razorpay, or internal microservices) and unreliable customer webhook receivers—absorbing traffic bursts, guaranteeing ordered delivery when requested, isolating broken destinations with distributed circuit breakers, and diagnosing dead-letter failures with PII-redacted AI triage.

---

## Why I Built It

Sending webhooks directly inside an API request handler breaks fast in production:
- If a customer's server takes 15 seconds to respond or returns `500`, your API threads block and events get lost.
- Retrying naively across multiple workers creates duplicate deliveries, out-of-order state updates, or retry storms when a downstream server recovers.
- When an event finally exhausts retries and lands in a Dead Letter Queue (DLQ), engineers waste time digging through redacted payloads and HTTP logs before deciding whether it is safe to replay.

Hookshot decouples ingestion from delivery so producers get a fast `202 Accepted` while workers handle signing, rate limiting, backoff, circuit breaking, observability, and triage asynchronously.

---

## System Architecture

### Multi-Container Cluster (Docker Compose)

```mermaid
flowchart LR
    Client["Producers / Dashboard UI"] -->|":80"| Nginx["Nginx Reverse Proxy\n(least_conn + passive failover)"]
    Nginx --> API1["FastAPI api-1 (:8000)"]
    Nginx --> API2["FastAPI api-2 (:8000)"]

    API1 & API2 --> PG[("PostgreSQL 16\nEvents, Tenants, Endpoints,\nDelivery Attempts, AI Cache")]
    API1 & API2 --> Redis[("Redis 7\nLua Rate Limiter &\nCircuit Breaker State")]

    PG -->|"FOR UPDATE SKIP LOCKED"| W1["Worker 1 (:9100)"]
    PG -->|"FOR UPDATE SKIP LOCKED"| W2["Worker 2 (:9100)"]

    W1 & W2 -->|Checks rate & circuit| Redis
    W1 & W2 -->|HMAC-SHA256 POST| Dest["Customer Webhook Receivers"]
    W1 & W2 -->|Failed DLQ redaction| Gemini["Gemini API\n(gemini-3.5-flash-lite)"]

    Prom["Prometheus (:9090)"] -->|"/metrics/prometheus"| API1 & API2
    Prom -->|"/metrics"| W1 & W2
```

### Dual Deployment Topology (Same Docker Image)

Hookshot runs cleanly in two modes from one `Dockerfile` controlled by `RUN_EMBEDDED_WORKER`:

| Mode | Topology | How It Runs |
|---|---|---|
| **Horizontal Scale (Docker Compose)** | `RUN_EMBEDDED_WORKER=false` | Separate `nginx`, `api-1`, `api-2`, `worker-1`, `worker-2`, `postgres`, `redis`, `migrate`, and `prometheus` containers |
| **Single-Container Cloud (`$0` Tier)** | `RUN_EMBEDDED_WORKER=true` | FastAPI launches `run_worker_loop` as an `asyncio.Task` inside its lifespan (with graceful drain before closing pools), paired with Neon PostgreSQL + Upstash TLS Redis on Render |

---

## Core Features & Engineering Decisions

### 1. Concurrency-Safe Queue Without Extra Broker Ops
- **Atomic Ingestion & Idempotency:** Incoming events use PostgreSQL `INSERT ... ON CONFLICT (endpoint_id, idempotency_key) DO NOTHING` so duplicate webhook retries return the original event without creating duplicate jobs.
- **Zero Double-Delivery Across Workers:** Competing workers claim ready rows via `SELECT ... FOR UPDATE SKIP LOCKED` backed by a partial index (`ix_webhook_events_ready_queue`) filtering only `PENDING` and `RETRYING` rows.
- **Per-Key FIFO Ordering:** When `ordering_key` is supplied (e.g., `order_123`), a partial index (`ix_webhook_events_fifo_inflight`) prevents a newer event for that key from dispatching before earlier events complete.
- **Crash Recovery:** Workers stamp `locked_at` when claiming a batch; a periodic reaper recovers stale `PROCESSING` rows back to `RETRYING` if a worker container dies mid-flight.

### 2. Distributed Resilience (Redis Lua + Exponential Backoff)
- **Token-Bucket Rate Limiting:** Atomic Redis Lua script enforces each endpoint's `rate_limit_per_sec` across all worker containers.
- **Circuit Breaker with Single-Flight Probe Lease:**
  - `CLOSED` trips to `OPEN` after consecutive failures cross threshold (`5`), cooling down for `30s`.
  - After cooldown, the first worker acquires an atomic `HALF_OPEN` probe lease; all other workers wait or reschedule without slamming a recovering receiver (`thundering herd` protection).
  - Rate-limit and circuit deferrals reschedule `next_retry_at` **without burning `attempt_count`** or writing noisy attempt rows.
- **Fails Open on Redis Outage:** If Redis temporarily drops, rate limiting and circuit breaking degrade open so legitimate customer traffic still delivers rather than taking down the gateway (while PostgreSQL still enforces tenant authentication and data integrity).
- **Backoff & `Retry-After`:** Uses Full Jitter exponential backoff (`min(300s, 5s * 2^(n-1))`) and respects RFC 9110 `Retry-After` headers on `429` and `503` responses (clamped to `3600s`).

### 3. Security & Signing Hardening
- **Tenant & Secret Storage:** API keys are stored only as SHA-256 hashes; endpoint signing secrets are encrypted at rest using Fernet (`ENCRYPTION_KEY`).
- **Zero-Downtime Secret Rotation:** `/api/v1/endpoints/{id}/rotate-secret` issues a new secret while keeping `previous_signing_secret_encrypted` valid until `secret_grace_until`, sending dual `v1=` signatures in `X-Hookshot-Signature` so receivers can upgrade smoothly.
- **Canonical Outbound Signatures & Provider Adapters:** Signs canonical JSON with `t=<unix>,v1=<hmac_sha256>` plus inbound raw-byte verification adapters for GitHub (`X-Hub-Signature-256`) and Razorpay (`X-Razorpay-Signature`).
- **Production SSRF & OOM Guards:** Blocks embedded URL credentials, cloud metadata IPs, private/loopback IP ranges, HTTP URLs in `APP_ENV=production`, and DNS rebinding right before outbound dispatch (`assert_safe_delivery_url`), while streaming responses capped at 16 KB to prevent memory exhaustion.
- **Proxy & Edge Controls:** OWASP security headers/CSP middleware, spoof-resistant rightmost `X-Forwarded-For` abuse rate limiting in production, and Nginx `server_tokens off` + `client_max_body_size 2m`.

### 4. GenAI DLQ Root-Cause Triage (With Safe Fallback)
- Events that exhaust `max_attempts` move to `FAILED` (DLQ).
- Clicking **Diagnose** runs PII/secret redaction (`redact_mapping` / `redact_text`) over payloads, headers, URLs, and response bodies, then asks `gemini-3.5-flash-lite` for a strict structured JSON diagnosis (`failure_category`, `replay_safety`, `root_cause`, `suggested_fix`) cached in PostgreSQL (`ai_diagnoses`).
- If `GEMINI_API_KEY` is missing, rate-limited, or times out, Hookshot drops smoothly to a deterministic HTTP-status classifier (`mode="fallback"`) so operators always get an answer.

### 5. Prometheus Observability & Nginx Failover
- Prometheus scrapes `api-1:8000` and `api-2:8000` directly at `/metrics/prometheus`, plus `worker-1:9100` and `worker-2:9100` at `/metrics`—never behind Nginx—so per-instance counters stay monotonic and `up == 0` identifies the exact failed container.
- All metric labels (`source`, `outcome`, `status_class`, `mode`) are strictly bounded enums to prevent high-cardinality time-series explosions.

| Metric Name | Type | Labels | Purpose |
|---|---|---|---|
| `hookshot_events_ingested_total` | Counter | `source`, `outcome` | Tracks `native`/`github`/`razorpay` vs `queued`/`deduplicated`/`filtered` |
| `hookshot_deliveries_total` | Counter | `outcome`, `status_class` | Tracks deliveries, retries, failures, and `deferred` (`circuit_open`, `rate_limited`, `endpoint_paused`) |
| `hookshot_delivery_duration_seconds` | Histogram | — | Outbound HTTP delivery latency distribution for `p50`/`p95`/`p99` PromQL |
| `hookshot_in_flight_deliveries` | Gauge | — | Active concurrent outbound HTTP deliveries across workers |
| `hookshot_circuit_trips_total` | Counter | — | Counts circuit breaker transitions to `OPEN` |
| `hookshot_ai_diagnoses_total` | Counter | `mode` | Tracks `gemini`, `cached`, and `fallback` AI triage runs |

---

## Database Design & Schema

Hookshot keeps every financial-style audit trail intact using **`ON DELETE RESTRICT`** across all foreign keys (`tenants` -> `endpoints` -> `webhook_events` -> `delivery_attempts` / `ai_diagnoses`).

```mermaid
erDiagram
    tenants ||--o{ endpoints : "owns (RESTRICT)"
    endpoints ||--o{ webhook_events : "receives (RESTRICT)"
    webhook_events ||--o{ delivery_attempts : "logs (RESTRICT)"
    webhook_events ||--o| ai_diagnoses : "caches 0..1 (RESTRICT)"

    tenants {
        uuid id PK
        varchar name
        varchar api_key_hash UK "SHA-256 hash"
        varchar api_key_prefix
        boolean is_active
        timestamptz created_at
        timestamptz updated_at
    }

    endpoints {
        uuid id PK
        uuid tenant_id FK
        text url
        text signing_secret_encrypted "Fernet ciphertext"
        text previous_signing_secret_encrypted "Rotation grace"
        timestamptz secret_grace_until
        jsonb subscribed_events "Wildcard patterns"
        int rate_limit_per_sec "CK > 0"
        int timeout_ms "CK 100..30000"
        boolean is_active
    }

    webhook_events {
        uuid id PK
        bigint sequence_id "Identity for FIFO"
        uuid endpoint_id FK
        varchar idempotency_key "UQ with endpoint_id"
        varchar correlation_id "Indexed trace ID"
        varchar ordering_key "Optional FIFO lane"
        varchar event_type
        jsonb payload
        jsonb headers
        varchar status "PENDING PROCESSING DELIVERED RETRYING FAILED"
        int attempt_count
        int max_attempts
        timestamptz next_retry_at "Partial queue index"
        timestamptz locked_at
    }

    delivery_attempts {
        uuid id PK
        uuid event_id FK
        int attempt_number "UQ with event_id"
        int http_status_code
        int latency_ms
        text response_body
        text error_message
        varchar worker_id
        timestamptz attempted_at
    }

    ai_diagnoses {
        uuid id PK
        uuid event_id FK "Unique"
        varchar failure_category "CK enum"
        varchar replay_safety "CK enum"
        text root_cause
        text suggested_fix
        varchar model_name
    }
```

Browse the full models in [`app/models/`](app/models) and schema migrations in [`alembic/versions/`](alembic/versions).

---

## Tech Stack

- **API & Workers:** Python 3.12+, FastAPI, Uvicorn, `httpx`, `asyncio`
- **Database & Migrations:** PostgreSQL 16, SQLAlchemy 2.0 (async `asyncpg`), Alembic
- **Coordination & Caching:** Redis 7 with atomic Lua scripts
- **GenAI Triage:** Google GenAI SDK (`gemini-3.5-flash-lite` default + rule fallback)
- **Reverse Proxy & Observability:** Nginx (`least_conn`), Prometheus (`prometheus-client`)
- **Frontend Console:** Minimalist zero-build SPA (`HTML`, `CSS`, `JavaScript`, Web Crypto HMAC simulator) served at `/`
- **CI/CD & Quality:** GitHub Actions, Ruff (style + Bandit `S` security rules), `pip-audit`, Pytest (**246 unit, integration, and chaos tests**), Docker & Docker Compose

---

## API Quick Reference

Interactive Swagger docs are available at `/docs` on any running instance.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/` | Web Control Plane & Simulator UI |
| `GET` | `/health/live`, `/health/ready` | Liveness probe and live Postgres + Redis readiness probe |
| `GET` | `/metrics/prometheus` | Prometheus text exposition metrics |
| `POST` | `/api/v1/tenants` | Provision a tenant and return one-time `hk_live_...` API key |
| `GET` | `/api/v1/tenants/me` | Get authenticated tenant details |
| `POST` | `/api/v1/endpoints` | Register outbound webhook URL, rate limit, timeout, and wildcard subscriptions |
| `GET`, `PATCH` | `/api/v1/endpoints`, `/api/v1/endpoints/{id}` | List, inspect, pause/resume, or update endpoint settings |
| `POST` | `/api/v1/endpoints/{id}/rotate-secret` | Rotate signing secret with dual-signature grace period |
| `GET`, `POST` | `/api/v1/endpoints/{id}/circuit`, `/circuit/reset` | Inspect Redis circuit state or manually reset back to `CLOSED` |
| `POST` | `/api/v1/ingest/{endpoint_id}` | Ingest outbound webhook (`Idempotency-Key`, `X-Correlation-ID`, `ordering_key`) |
| `POST` | `/api/v1/ingest/{provider}/{endpoint_id}` | Verify and ingest `github` (`X-Hub-Signature-256`) or `razorpay` (`X-Razorpay-Signature`) webhooks |
| `GET` | `/api/v1/events`, `/api/v1/events/{id}`, `/api/v1/metrics` | Query tenant event stream, attempt history, and dashboard JSON summary |
| `GET`, `POST` | `/api/v1/dlq`, `/api/v1/dlq/{id}/replay`, `/api/v1/dlq/{id}/diagnose` | Inspect failed DLQ events, replay back to `PENDING`, or run Gemini root-cause triage |

---

## Running Locally

### Option 1: Full Production-Like Cluster (9 Containers)

Runs `postgres`, `redis`, one-shot `migrate` (`alembic upgrade head`), `api-1`, `api-2`, `worker-1`, `worker-2`, `nginx` (`:80`), and `prometheus` (`:9090`):

```bash
# 1. Configure environment
cp .env.example .env
# Generate a Fernet key and set ENCRYPTION_KEY in .env:
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# 2. Build and boot all 9 services
docker compose up -d --build
docker compose ps -a
```

- **Dashboard & API (via Nginx):** `http://localhost`
- **Prometheus UI & Targets:** `http://localhost:9090` (`Status -> Targets`)
- **Stop without wiping DB data:** `docker compose down`

### Option 2: Fast Local Development (Hot Reload)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Boot Postgres (port 5433) and Redis (port 6379)
docker compose up -d postgres redis

# Apply migrations and start API + Worker
alembic upgrade head
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
# In a second terminal:
python -m app.workers.delivery_worker
```

---

## Testing & Verification

GitHub Actions (`.github/workflows/ci.yml`) runs three checks on every push and pull request to `main`:
1. **`lint-and-security`:** `ruff check .`, `ruff check --select S --ignore S105 app/`, and `pip-audit --desc`
2. **`test`:** Applies `alembic upgrade head` + `alembic check` against live `postgres:16-alpine` and `redis:7-alpine` containers, then runs all **246** `pytest` unit, integration, security, Prometheus, and chaos tests
3. **`docker-build`:** Builds the production image, asserts non-root execution (`whoami == hookshot`), and verifies container module imports

Run the full check suite locally:

```bash
ruff check .
ruff check --select S --ignore S105 app/
alembic check
pytest -v
```

---

## Repository Structure

```text
Hookshot/
├── .github/workflows/ci.yml    # Lint, Bandit security, pip-audit, Postgres/Redis tests, Docker smoke CI
├── alembic/                    # Schema migrations (initial schema, AI triage, secret rotation)
├── app/
│   ├── api/v1/                 # FastAPI routers (tenants, endpoints, ingest, providers, events, DLQ)
│   ├── core/                   # Config, security/Fernet, HMAC signing, retry/Retry-After, SSRF, Prometheus
│   ├── models/                 # SQLAlchemy 2.0 async models
│   ├── schemas/                # Pydantic v2 request/response schemas
│   ├── services/               # Business logic, Redis Lua scripts, Gemini AI triage
│   ├── static/                 # Minimalist SPA Control Plane UI
│   ├── workers/                # Async SKIP LOCKED delivery worker + stale lock reaper
│   └── main.py                 # FastAPI app, middleware, /health/*, /metrics/prometheus, embedded worker
├── nginx/nginx.conf            # least_conn reverse proxy + passive health checks + failover
├── prometheus/prometheus.yml   # Scrape config for API and worker replicas
├── tests/                      # Unit, integration, security hardening, chaos, and Prometheus tests
├── Dockerfile                  # Non-root Python 3.12-slim production image
└── docker-compose.yml          # 9-container local cluster orchestration
```