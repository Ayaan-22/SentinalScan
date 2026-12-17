"""
Security middleware stack for SentinalScan API.

SecurityHeadersMiddleware  — adds defensive response headers, strips server fingerprints.
SensitiveDataSanitizer     — masks secrets in log output.
sanitize_log_message()     — escapes HTML-special chars from scan payloads before
                             WebSocket streaming (prevents XSS in devtools / extensions).
"""

from collections import defaultdict, deque
import html
import re
import time
from typing import ClassVar

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.core.config import settings


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add defensive headers and strip stack fingerprints from every response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        h = response.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["X-XSS-Protection"] = "0"  # disable broken legacy auditor
        # Remove server fingerprints safely
        if "server" in h:
            del h["server"]
        if "x-powered-by" in h:
            del h["x-powered-by"]
        return response


class SensitiveDataSanitizer(BaseHTTPMiddleware):
    """Mask secrets that might leak into log output or error responses."""

    _MASK = re.compile(
        r'("(?:auth_token|password|cookie|secret|api_key|authorization)[^"]*":\s*")([^"]+)(")',
        re.IGNORECASE,
    )

    @classmethod
    def sanitize(cls, text: str) -> str:
        return cls._MASK.sub(r"\1[REDACTED]\3", text)

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        
        # Only sanitize if it's a JSON response where secrets might leak
        content_type = response.headers.get("content-type", "").lower()
        if "application/json" in content_type:
            # We need to read the body to sanitize it
            body = b""
            async for chunk in response.body_iterator:
                body += chunk
            
            try:
                text = body.decode("utf-8")
                sanitized_text = self.sanitize(text)
                sanitized_body = sanitized_text.encode("utf-8")
                
                headers = dict(response.headers)
                headers.pop("content-length", None)
                return Response(
                    content=sanitized_body,
                    status_code=response.status_code,
                    headers=headers,
                    media_type=response.media_type or content_type.split(";")[0],
                )
            except UnicodeDecodeError:
                # If decoding fails, return original response
                headers = dict(response.headers)
                headers.pop("content-length", None)
                return Response(
                    content=body,
                    status_code=response.status_code,
                    headers=headers,
                    media_type=response.media_type or content_type.split(";")[0],
                )
                
        return response


# ── Payload sanitizer for WebSocket log stream ────────────────────────────────
_UNSAFE_CHARS = re.compile(r'[<>"\'`&]')


def sanitize_log_message(msg: str) -> str:
    """Escape HTML-special chars from scan payloads before WebSocket streaming.

    React JSX escapes by default, but the raw WebSocket JSON is accessible to
    browser extensions and developer tools. This prevents XSS in those contexts.
    """
    return _UNSAFE_CHARS.sub(
        lambda m: html.escape(m.group(), quote=True), msg
    )


class MaxBodySizeMiddleware(BaseHTTPMiddleware):
    """Reject oversized request bodies to protect server memory."""

    def __init__(self, app, max_bytes: int | None = None):
        super().__init__(app)
        self.max_bytes = max_bytes or settings.MAX_REQUEST_BODY_BYTES

    async def dispatch(self, request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > self.max_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Request body too large"},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header"},
                )
        return await call_next(request)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """In-memory sliding-window rate limiter for API routes and failed auth."""

    _instances: ClassVar[list["RateLimitMiddleware"]] = []

    def __init__(self, app):
        super().__init__(app)
        self._general_hits: dict[str, deque[float]] = defaultdict(deque)
        self._scan_hits: dict[str, deque[float]] = defaultdict(deque)
        self._auth_failures: dict[str, deque[float]] = defaultdict(deque)
        RateLimitMiddleware._instances.append(self)

    @classmethod
    def reset_all(cls) -> None:
        """Clear all rate-limit buckets (used between isolated test cases)."""
        for instance in cls._instances:
            instance._general_hits.clear()
            instance._scan_hits.clear()
            instance._auth_failures.clear()

    @staticmethod
    def _client_ip(request: Request) -> str:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    @staticmethod
    def _prune(bucket: deque[float], now: float, window: int) -> None:
        cutoff = now - window
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    @staticmethod
    def _retry_after(bucket: deque[float], now: float, window: int) -> int:
        if not bucket:
            return window
        return max(1, int(window - (now - bucket[0])) + 1)

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if request.method == "OPTIONS" or path == "/health":
            return await call_next(request)

        now = time.monotonic()
        window = settings.RATE_LIMIT_WINDOW_SECONDS
        ip = self._client_ip(request)

        # 1. Block IPs with repeated failed API-key attempts
        fail_bucket = self._auth_failures[ip]
        self._prune(fail_bucket, now, window)
        if len(fail_bucket) >= settings.RATE_LIMIT_AUTH_FAILURES_PER_WINDOW:
            retry = self._retry_after(fail_bucket, now, window)
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many failed authentication attempts. Try again later."},
                headers={"Retry-After": str(retry)},
            )

        # 2. Tighter limit on scan starts and policy registrations
        is_scan_write = request.method == "POST" and path.rstrip("/") in (
            f"{settings.API_V1_STR}/scan",
            f"{settings.API_V1_STR}/scan/policies",
        )
        if is_scan_write:
            scan_bucket = self._scan_hits[ip]
            self._prune(scan_bucket, now, window)
            if len(scan_bucket) >= settings.RATE_LIMIT_SCAN_STARTS_PER_WINDOW:
                retry = self._retry_after(scan_bucket, now, window)
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Scan rate limit exceeded. Please wait before starting another scan."},
                    headers={"Retry-After": str(retry)},
                )
            scan_bucket.append(now)

        # 3. General API rate limit
        if path.startswith(settings.API_V1_STR):
            gen_bucket = self._general_hits[ip]
            self._prune(gen_bucket, now, window)
            if len(gen_bucket) >= settings.RATE_LIMIT_REQUESTS_PER_WINDOW:
                retry = self._retry_after(gen_bucket, now, window)
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Slow down requests."},
                    headers={"Retry-After": str(retry)},
                )
            gen_bucket.append(now)

        response = await call_next(request)
        if response.status_code in (401, 403):
            fail_bucket.append(now)
        return response
