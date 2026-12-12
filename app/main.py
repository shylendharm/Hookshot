import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dlq import router as dlq_router
from app.api.v1.events import router as events_router
from app.api.v1.ingest import router as ingest_router
from app.api.v1.management import router as management_router
from app.api.v1.providers import router as providers_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.metrics import render_prometheus_metrics
from app.core.middleware import CorrelationIdMiddleware, SecurityHeadersMiddleware
from app.core.redis import close_redis, get_redis
from app.db.session import engine, get_db
from app.workers.delivery_worker import run_worker_loop

settings = get_settings()
configure_logging(settings.LOG_LEVEL)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Manage application startup, optional embedded worker, and graceful shutdown."""
    current_settings = get_settings()
    logger.info("Starting %s in %s mode", current_settings.APP_NAME, current_settings.APP_ENV)

    worker_stop_event: asyncio.Event | None = None
    worker_task: asyncio.Task[None] | None = None
    if current_settings.RUN_EMBEDDED_WORKER:
        logger.info("Starting embedded delivery worker inside API process")
        worker_stop_event = asyncio.Event()
        worker_task = asyncio.create_task(
            run_worker_loop(
                stop_event=worker_stop_event,
                worker_id="embedded-worker",
            )
        )

    try:
        yield
    finally:
        if worker_stop_event is not None and worker_task is not None:
            logger.info("Stopping embedded delivery worker")
            worker_stop_event.set()
            try:
                await asyncio.wait_for(worker_task, timeout=10.0)
            except TimeoutError:
                worker_task.cancel()
                with suppress(asyncio.CancelledError):
                    await worker_task

        logger.info(
            "Shutting down %s; closing database and Redis pools",
            current_settings.APP_NAME,
        )
        await close_redis()
        await engine.dispose()


app = FastAPI(
    title=settings.APP_NAME,
    version="0.1.0",
    lifespan=lifespan,
)
if settings.APP_ENV != "production":
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Idempotency-Key",
            "X-Correlation-ID",
        ],
        expose_headers=["X-Correlation-ID"],
    )
app.add_middleware(CorrelationIdMiddleware)
app.include_router(management_router)
app.include_router(ingest_router)
app.include_router(dlq_router)
app.include_router(providers_router)
app.include_router(events_router)
app.add_middleware(GZipMiddleware, minimum_size=500)
app.add_middleware(SecurityHeadersMiddleware)

STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
async def serve_dashboard() -> FileResponse:
    """Serve the Hookshot Control Plane single-page web UI."""
    return FileResponse(
        STATIC_DIR / "index.html",
        headers={"Cache-Control": "no-cache"},
    )

@app.get("/health/live", tags=["health"])
async def liveness_check() -> dict[str, str]:
    """Return 200 OK as long as the API process and event loop are responsive."""
    return {"status": "alive"}


@app.get("/health/ready", tags=["health"])
async def readiness_check(
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis: Annotated[Redis, Depends(get_redis)],
) -> dict[str, object]:
    """Verify live connectivity to PostgreSQL and Redis before serving traffic."""
    checks: dict[str, str] = {"postgres": "ok", "redis": "ok"}

    try:
        await db.execute(text("SELECT 1"))
    except Exception:
        logger.exception("Readiness check failed for PostgreSQL")
        checks["postgres"] = "unavailable"

    try:
        await redis.ping()
    except Exception:
        logger.exception("Readiness check failed for Redis")
        checks["redis"] = "unavailable"

    if any(value != "ok" for value in checks.values()):
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready", "checks": checks}

    return {"status": "ready", "checks": checks}

@app.get("/metrics/prometheus", tags=["observability"])
async def prometheus() -> Response:
    """Expose Prometheus text-format metrics for scraping."""
    payload, content_type = render_prometheus_metrics()
    return Response(content=payload, media_type=content_type)