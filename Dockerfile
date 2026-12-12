FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install third-party dependencies first so code edits reuse Docker layer cache
COPY pyproject.toml ./
RUN mkdir -p app \
    && pip install --no-cache-dir . \
    && rm -rf app

# Copy application source and database migrations
COPY app ./app
COPY alembic.ini ./
COPY alembic ./alembic

# Run as a non-root user for container least-privilege security
RUN groupadd --system hookshot \
    && useradd --system --gid hookshot --create-home hookshot \
    && chown -R hookshot:hookshot /app

USER hookshot

EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
