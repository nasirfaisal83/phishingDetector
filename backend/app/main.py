"""FastAPI application: API routes first, then the built React UI as static files.

Each request gets a new server-generated UUID. It is returned in X-Request-ID, included in error
bodies and logged once in a `request_completed` event. Dependency problems get their own
focused events (history_write_failed, history_read_failed, reputation_unavailable).
"""

from __future__ import annotations

import logging
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import MultipartParser, parse_options_header
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Match

from .logging_setup import configure_logging, log_event
from .reputation import ReputationClient, build_client
from .scanner.analyze import analyze
from .scanner.models import WarningOut
from .scanner.parser import InputError
from .scanner.rules import RULES_VERSION
from .schemas import Health, Ready, ScanDetail, ScanList, ScanResponse, ScanSummary
from .settings import Settings, get_settings
from .storage import HistoryUnavailable, Storage, utc_now

MULTIPART_OVERHEAD = 16 * 1024  # room for boundaries and part headers around the file
MAX_MULTIPART_PARTS = 3

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
}


# ---------------------------------------------------------------------------- middleware


class RequestContextMiddleware:
    """Pure ASGI middleware: request ID, response headers and one completion log event."""

    def __init__(self, app, settings: Settings, route_template):
        self.app = app
        self.settings = settings
        self.route_template = route_template

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = str(uuid.uuid4())
        fields: dict[str, Any] = {}
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        state["log_fields"] = fields
        status = {"code": 500}
        start = time.perf_counter()
        is_api = scope["path"].startswith("/api/")

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                if self.settings.demo_node_header:
                    headers["X-Demo-Node"] = self.settings.node_id
                for key, value in SECURITY_HEADERS.items():
                    headers.setdefault(key, value)
                if is_api or scope["path"] in ("/health", "/ready"):
                    headers["Cache-Control"] = "no-store"
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            status_code = status["code"]
            log_event(
                "request_completed",
                logging.WARNING if status_code >= 500 else logging.INFO,
                request_id=request_id,
                method=scope.get("method"),
                route=self.route_template(scope),
                status=status_code,
                duration_ms=round((time.perf_counter() - start) * 1000, 1),
                **fields,
            )


# ---------------------------------------------------------------------------- helpers


def _error(request: Request, status: int, code: str, message: str) -> JSONResponse:
    request_id = getattr(request.state, "request_id", None)
    fields = getattr(request.state, "log_fields", None)
    if isinstance(fields, dict):
        fields.setdefault("error_code", code)
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message, "request_id": request_id}},
        headers={"X-Request-ID": request_id} if request_id else None,
    )


async def read_upload(request: Request, max_bytes: int) -> tuple[str | None, bytes]:
    """Stream a multipart body with a hard byte cap. Returns (filename, file bytes).

    Enforced while reading, so a missing or false Content-Length cannot bypass the limit. Nothing
    is spooled to disk, and exactly one part named 'file' is accepted.
    """
    ctype, params = parse_options_header(request.headers.get("content-type", ""))
    boundary = params.get(b"boundary")
    if ctype != b"multipart/form-data" or not boundary:
        raise InputError("expected_multipart", "Send the email as multipart/form-data in a field named 'file'.", 415)
    limit = max_bytes + MULTIPART_OVERHEAD
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise InputError("file_too_large", f"File exceeds the {max_bytes // 1024} KiB limit.", 413)

    parts: list[dict[str, Any]] = []
    header_field = bytearray()
    header_value = bytearray()

    def on_part_begin() -> None:
        if len(parts) >= MAX_MULTIPART_PARTS:
            raise InputError("unexpected_fields", "Upload exactly one file in a field named 'file'.", 422)
        parts.append({"headers": {}, "data": bytearray()})

    def on_header_field(data: bytes, start: int, end: int) -> None:
        header_field.extend(data[start:end])

    def on_header_value(data: bytes, start: int, end: int) -> None:
        header_value.extend(data[start:end])

    def on_header_end() -> None:
        parts[-1]["headers"][bytes(header_field).lower()] = bytes(header_value)
        header_field.clear()
        header_value.clear()

    def on_part_data(data: bytes, start: int, end: int) -> None:
        parts[-1]["data"].extend(data[start:end])

    parser = MultipartParser(
        boundary,
        {
            "on_part_begin": on_part_begin,
            "on_header_field": on_header_field,
            "on_header_value": on_header_value,
            "on_header_end": on_header_end,
            "on_part_data": on_part_data,
        },
    )
    received = 0
    try:
        async for chunk in request.stream():
            received += len(chunk)
            if received > limit:
                raise InputError("file_too_large", f"File exceeds the {max_bytes // 1024} KiB limit.", 413)
            parser.write(chunk)
        parser.finalize()
    except MultipartParseError:
        raise InputError("malformed_upload", "The upload could not be read as multipart form data.", 400) from None

    file_part = None
    for part in parts:
        _, disp = parse_options_header(part["headers"].get(b"content-disposition", b""))
        if disp.get(b"name") != b"file" or file_part is not None:
            raise InputError("unexpected_fields", "Upload exactly one file in a field named 'file'.", 422)
        file_part = (disp.get(b"filename", b"").decode("utf-8", "replace") or None, bytes(part["data"]))
    if file_part is None:
        raise InputError("missing_file", "No file was uploaded. Use the form field named 'file'.", 422)
    if len(file_part[1]) > max_bytes:
        raise InputError("file_too_large", f"File exceeds the {max_bytes // 1024} KiB limit.", 413)
    return file_part


def _summary(row: dict[str, Any]) -> ScanSummary:
    return ScanSummary(**{k: row[k] for k in ScanSummary.model_fields})


# ---------------------------------------------------------------------------- app factory


def create_app(
    settings: Settings | None = None,
    storage: Storage | None = None,
    reputation: ReputationClient | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.node_id, settings.release, settings.log_level)
    storage = storage if storage is not None else Storage(settings)
    if reputation is None:
        key = settings.read_secret_file(settings.virustotal_api_key_file) if settings.virustotal_api_key_file else ""
        reputation = build_client(settings.reputation_mode, key)
    rule_config = settings.rule_config()
    authenticator = settings.authenticator()

    # Liveness self-test: the rules must load and score a known input.
    probe = analyze(b"From: a@example.org\n\nact now", "probe.txt", rule_config)
    rules_ok = probe.score == 10

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        log_event("startup", rules_version=RULES_VERSION, detail=f"history={'on' if storage.enabled else 'off'}")
        yield
        await run_in_threadpool(storage.close)
        log_event("shutdown")

    app = FastAPI(
        title="Email Phishing Detector",
        version=RULES_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    def route_template(scope) -> str:
        for route in app.router.routes:
            match, _ = route.matches(scope)
            if match == Match.FULL:
                path = getattr(route, "path", "") or "/"
                return "static" if path in ("", "/") and route.__class__.__name__ == "Mount" else path
        return "unmatched"

    app.add_middleware(RequestContextMiddleware, settings=settings, route_template=route_template)

    # ------------------------------------------------------------------ errors

    @app.exception_handler(InputError)
    async def input_error(request: Request, exc: InputError):
        return _error(request, exc.status, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        names = sorted({str(e.get("loc", ["?"])[-1]) for e in exc.errors()})
        return _error(request, 422, "invalid_parameters", f"Invalid or missing parameter(s): {', '.join(names)}.")

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        codes = {404: "not_found", 405: "method_not_allowed"}
        return _error(request, exc.status_code, codes.get(exc.status_code, "http_error"), "Request not handled.")

    @app.exception_handler(HistoryUnavailable)
    async def history_error(request: Request, exc: HistoryUnavailable):
        log_event("history_read_failed", logging.WARNING, request_id=request.state.request_id, error_code=exc.code)
        request.state.log_fields["error_code"] = exc.code
        return _error(request, 503, "history_unavailable", "Scan history is temporarily unavailable.")

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception):
        log_event(
            "unhandled_error",
            logging.ERROR,
            request_id=getattr(request.state, "request_id", None),
            error_code=type(exc).__name__,
        )
        return _error(request, 500, "internal_error", "Unexpected server error. Quote the request ID when reporting.")

    # ------------------------------------------------------------------ health

    @app.get("/health", response_model=Health)
    async def health():
        # Async and dependency-free on purpose: a database or provider outage, or a saturated
        # threadpool, must not make the load balancer replace healthy nodes.
        if not rules_ok:
            return JSONResponse(status_code=503, content={"status": "rules_failed"})
        return Health(status="ok", node_id=settings.node_id, release=settings.release, rules_version=RULES_VERSION)

    @app.get("/ready", response_model=Ready)
    async def ready(request: Request):
        try:
            version = await run_in_threadpool(storage.ready_check)
        except HistoryUnavailable as exc:
            request.state.log_fields["error_code"] = exc.code
            return JSONResponse(status_code=503, content={"status": "not_ready", "history": exc.code})
        return Ready(status="ready", history="ok", schema_version=version)

    # ------------------------------------------------------------------ scans

    @app.post("/api/scans", response_model=ScanResponse)
    async def create_scan(request: Request):
        fields = request.state.log_fields
        filename, data = await read_upload(request, settings.max_upload_bytes)
        result = await run_in_threadpool(
            analyze,
            data,
            filename or "upload.txt",
            rule_config,
            reputation,
            settings.reputation_approved_hosts,
            settings.reputation_allow_hashes,
            authenticator,
        )
        del data  # the upload is never persisted
        scan_id = uuid.uuid4()
        created_at = utc_now()
        warnings = list(result.warnings)
        fields.update(
            scan_id=str(scan_id),
            score=result.score,
            verdict=result.verdict,
            rules_version=result.rules_version,
            reputation_status=result.reputation_status,
            reputation_ms=result.reputation_ms,
            auth_status=result.authentication.status if result.authentication else None,
        )
        if result.reputation_status == "unavailable":
            log_event(
                "reputation_unavailable",
                logging.WARNING,
                request_id=request.state.request_id,
                reputation_ms=result.reputation_ms,
            )

        history_saved = False
        db_start = time.perf_counter()
        row = {
            "scan_id": scan_id,
            "created_at": created_at,
            "request_id": uuid.UUID(request.state.request_id),
            "input_format": result.input_format,
            "score": result.score,
            "verdict": result.verdict,
            "rules_version": result.rules_version,
            "findings": [f.model_dump(mode="json") for f in result.findings],
            "breakdown": result.breakdown.model_dump(mode="json"),
            "reputation_status": result.reputation_status,
            "warning_codes": [w.code for w in result.warnings],
            "partial_coverage": result.partial_coverage,
            "duration_ms": result.duration_ms,
            "node_id": settings.node_id,
            "auth_status": result.authentication.status if result.authentication else "disabled",
        }
        try:
            await run_in_threadpool(storage.insert_scan, row)
            history_saved = True
        except HistoryUnavailable as exc:
            fields["error_code"] = exc.code
            log_event(
                "history_write_failed" if exc.code != "history_disabled" else "history_write_skipped",
                logging.WARNING,
                request_id=request.state.request_id,
                scan_id=str(scan_id),
                error_code=exc.code,
            )
            warnings.append(
                WarningOut(
                    code="history_write_failed" if exc.code != "history_disabled" else "history_disabled",
                    message="The scan completed but was NOT saved to history. It will not appear in recent scans.",
                )
            )
        fields["db_ms"] = round((time.perf_counter() - db_start) * 1000, 1)
        fields["history_saved"] = history_saved

        return ScanResponse(
            scan_id=scan_id,
            request_id=uuid.UUID(request.state.request_id),
            created_at=created_at,
            history_saved=history_saved,
            warnings=warnings,
            node_id=settings.node_id,
            **result.model_dump(
                include={
                    "score", "verdict", "verdict_label", "guidance", "rules_version", "findings", "breakdown",
                    "coverage", "reputation_status", "partial_coverage", "duration_ms", "authentication",
                    "trust_evidence", "verification_gaps",
                }
            ),
        )  # fmt: skip

    @app.get("/api/scans", response_model=ScanList)
    def list_scans(request: Request, limit: int = Query(20, ge=1, le=100)):
        start = time.perf_counter()
        rows = storage.list_scans(limit)
        request.state.log_fields["db_ms"] = round((time.perf_counter() - start) * 1000, 1)
        log_event("history_read", request_id=request.state.request_id, count=len(rows), limit=limit)
        return ScanList(items=[_summary(r) for r in rows], limit=limit)

    @app.get("/api/scans/{scan_id}", response_model=ScanDetail)
    def get_scan(request: Request, scan_id: uuid.UUID):
        row = storage.get_scan(scan_id)
        if row is None:
            return _error(request, 404, "scan_not_found", "No saved scan has that ID.")
        request.state.log_fields["scan_id"] = str(scan_id)
        return ScanDetail(**row)

    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    async def api_not_found(request: Request, rest: str):
        return _error(request, 404, "not_found", "Unknown API route.")

    # ------------------------------------------------------------------ UI (mounted last)

    static_dir = settings.static_dir
    if static_dir and Path(static_dir, "index.html").is_file():
        app.mount("/", StaticFiles(directory=static_dir, html=True), name="ui")
    else:

        @app.get("/", include_in_schema=False)
        async def no_ui():
            return JSONResponse({"message": "UI not built. API is available under /api/."})

    return app


def app_factory() -> FastAPI:  # uvicorn --factory app.main:app_factory
    return create_app()
