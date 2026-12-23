# syntax=docker/dockerfile:1.7
# One immutable image serves both the React UI and the FastAPI API on port 8000.
# Build for the production platform explicitly:
#   docker build --platform linux/amd64 -t phishing-detector:<release> .

# ---- 1. Build the React UI (runs on the build machine's native platform) --------------------
FROM --platform=$BUILDPLATFORM node:24-alpine AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/index.html frontend/tsconfig.json frontend/vite.config.ts ./
COPY frontend/src ./src
RUN npx tsc -b && npx vite build

# ---- 2. Resolve Python dependencies from the locked file ---------------------------------
FROM python:3.12-slim AS deps
COPY --from=ghcr.io/astral-sh/uv:0.13.17 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3.12
WORKDIR /build
COPY backend/pyproject.toml backend/uv.lock ./
# --frozen: fail if the lock is out of date. --no-dev: no test tools. The "ops" group is not a default group.
RUN uv sync --frozen --no-dev --no-install-project

# ---- 3. Minimal non-root runtime ------------------------------------------------------------
FROM python:3.12-slim AS runtime
ARG RELEASE=dev
RUN useradd --system --uid 10001 --no-create-home --home-dir /app --shell /usr/sbin/nologin app
COPY --from=deps /opt/venv /opt/venv
WORKDIR /app
COPY backend/app ./app
COPY backend/migrations ./migrations
COPY --from=ui /ui/dist ./static
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    STATIC_DIR=/app/static \
    MIGRATIONS_DIR=/app/migrations \
    RELEASE=${RELEASE} \
    WEB_CONCURRENCY=2
LABEL org.opencontainers.image.title="phishing-detector" \
      org.opencontainers.image.revision="${RELEASE}"
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]
STOPSIGNAL SIGTERM
# exec form: uvicorn is PID 1 and receives SIGTERM directly for a graceful shutdown.
CMD ["sh", "-c", "exec uvicorn --factory app.main:app_factory --host 0.0.0.0 --port 8000 --workers ${WEB_CONCURRENCY} --no-server-header --no-access-log --timeout-graceful-shutdown 20 --timeout-keep-alive 65"]
