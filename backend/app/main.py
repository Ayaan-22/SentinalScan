import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.v1.router import api_router
from app.core.config import settings
from app.core.logging import setup_logging
from app.core.security import is_valid_api_key, validate_configured_api_key
from app.core.version import APP_VERSION
from app.middleware import (
    MaxBodySizeMiddleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
    SensitiveDataSanitizer,
    sanitize_log_message,
)
from app.services.scanner.manager import scan_manager

# Setup logging
setup_logging()
logger = logging.getLogger(__name__)

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan — startup validation + shutdown cleanup."""
    # ── Startup ──────────────────────────────────────────────────────────────
    validate_configured_api_key()
    logger.info(
        f"SentinalScan API starting up - key entropy OK ({len(settings.API_KEY)} chars)"
    )
    logger.warning("Authorized testing only. Scan only systems you own or have explicit permission to test.")
    try:
        yield
    finally:
        # Render sends SIGTERM during deploys/restarts. Cancel scans and let
        # their engine finally blocks close outbound clients before exit.
        logger.info("SentinalScan API shutting down; stopping active scans")
        tasks = [task for task in scan_manager.tasks.values() if not task.done()]
        for task in tasks:
            task.cancel()
        if tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True), timeout=8.0
                )
            except TimeoutError:
                logger.warning("Timed out waiting for active scans to stop")

app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json" if settings.ENABLE_DOCS else None,
    version=APP_VERSION,
    docs_url="/docs" if settings.ENABLE_DOCS else None,
    redoc_url=None,
    lifespan=lifespan,
)

# ── Middleware (order matters: outermost runs first) ──────────────────────────
# 1. Security headers — runs on every response
app.add_middleware(SecurityHeadersMiddleware)

# 2. Sensitive data sanitizer — masks secrets in error responses
app.add_middleware(SensitiveDataSanitizer)

# 3. Request size & rate limits — protect against payload floods and brute force
app.add_middleware(MaxBodySizeMiddleware)
app.add_middleware(RateLimitMiddleware)

# 4. CORS — restrict to known dev origins, lock down methods and headers
if settings.BACKEND_CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[str(origin) for origin in settings.BACKEND_CORS_ORIGINS],
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-API-Key"],
    )


# ── Global Exception Handlers ─────────────────────────────────────────────────
@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    message = exc.detail if isinstance(exc.detail, str) else "Request error"
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "detail": exc.detail,
            "error": {
                "code": f"http_{exc.status_code}",
                "status": exc.status_code,
                "message": message,
            },
        },
        headers=getattr(exc, "headers", None),
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    formatted = []
    for err in exc.errors():
        loc = ".".join(str(part) for part in err.get("loc", []) if part != "body")
        msg = err.get("msg", "Invalid value")
        formatted.append(f"{loc}: {msg}" if loc else msg)
    summary = "; ".join(formatted) or "Invalid request parameters"
    return JSONResponse(
        status_code=422,
        content={
            "detail": summary,
            "error": {
                "code": "validation_error",
                "status": 422,
                "message": summary,
                "fields": formatted,
            },
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    message = "An unexpected internal error occurred. Please try again later."
    return JSONResponse(
        status_code=500,
        content={
            "detail": message,
            "error": {
                "code": "internal_server_error",
                "status": 500,
                "message": message,
            },
        },
    )

app.include_router(api_router, prefix=settings.API_V1_STR)

@app.get("/health")
def health_check():
    try:
        scan_manager.authorization_store.check_health()
    except Exception:
        logger.exception("Health check failed for the scan policy database")
        return JSONResponse(
            status_code=503,
            content={"status": "unavailable", "dependency": "scan_policy_database"},
        )
    return {"status": "ok", "version": APP_VERSION, "project": settings.PROJECT_NAME}


# ─── WebSocket endpoint for real-time scan logs ───────────────────────────
@app.websocket("/ws/logs/{scan_id}")
async def websocket_logs(websocket: WebSocket, scan_id: str):
    """Stream scan logs in real-time via WebSocket.
    
    Log messages are sanitized before transmission to prevent XSS payloads
    (e.g. '<script>alert(1)</script>') from reaching the client raw.
    """
    api_key = websocket.query_params.get("api_key") or websocket.query_params.get("token")
    if not is_valid_api_key(api_key):
        await websocket.close(code=1008)
        return

    await websocket.accept()
    if not scan_manager.get_scan(scan_id):
        await websocket.send_json({
            "type": "error",
            "status": "not_found",
            "message": "Scan not found",
        })
        await websocket.close(code=1008)
        return
    
    last_index = 0
    try:
        while True:
            logs = scan_manager.get_logs(scan_id)
            
            # Send only new log entries
            if len(logs) > last_index:
                new_logs = logs[last_index:]
                for log_entry in new_logs:
                    # Sanitize the message to escape any XSS payloads
                    safe_entry = {
                        **log_entry,
                        "message": sanitize_log_message(log_entry.get("message", "")),
                    }
                    await websocket.send_json(safe_entry)
                last_index = len(logs)
            
            # Check if scan is complete
            scan = scan_manager.get_scan(scan_id)
            if scan and scan.status.value in ("completed", "failed", "stopped"):
                # Send remaining logs then close
                logs = scan_manager.get_logs(scan_id)
                if len(logs) > last_index:
                    for log_entry in logs[last_index:]:
                        safe_entry = {
                            **log_entry,
                            "message": sanitize_log_message(log_entry.get("message", "")),
                        }
                        await websocket.send_json(safe_entry)
                await websocket.send_json({
                    "type": "scan_complete",
                    "status": scan.status.value,
                    "message": f"Scan {scan.status.value}"
                })
                break
            
            await asyncio.sleep(0.5)
            
    except WebSocketDisconnect:
        logger.debug(f"WebSocket client disconnected for scan {scan_id}")
    except Exception:
        logger.exception("WebSocket error for scan %s", scan_id)


if __name__ == "__main__":
    import os

    import uvicorn

    # Honor the platform-assigned port when launched as a Python module/script.
    # Render's Dockerfile has its own command, but local and alternate platform
    # entry points should use the same externally reachable binding.
    uvicorn.run(
        "app.main:app",
        host=os.environ.get("HOST", "0.0.0.0"),  # nosec B104 - required for Render ingress
        port=int(os.environ.get("PORT", settings.PORT)),
        reload=os.environ.get("RELOAD", "").lower() == "true",
    )
