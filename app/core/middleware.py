import re
import uuid

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.logging import reset_correlation_id, set_correlation_id

CORRELATION_ID_HEADER = "X-Correlation-ID"
_VALID_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


def _extract_or_generate_correlation_id(headers: Headers) -> str:
    """Return a validated incoming X-Correlation-ID or generate a fresh UUIDv4."""
    incoming = headers.get(CORRELATION_ID_HEADER, "").strip()
    if incoming and _VALID_CORRELATION_ID_RE.match(incoming):
        return incoming
    return str(uuid.uuid4())


class CorrelationIdMiddleware:
    """Pure ASGI middleware that propagates X-Correlation-ID per request."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        correlation_id = _extract_or_generate_correlation_id(headers)

        state = scope.setdefault("state", {})
        state["correlation_id"] = correlation_id

        async def send_with_correlation_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_headers = MutableHeaders(scope=message)
                response_headers[CORRELATION_ID_HEADER] = correlation_id
            await send(message)

        token = set_correlation_id(correlation_id)
        try:
            await self.app(scope, receive, send_with_correlation_id)
        finally:
            reset_correlation_id(token)

_DOCS_PREFIXES = ("/docs", "/redoc")
_UI_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


class SecurityHeadersMiddleware:
    """Pure ASGI middleware attaching OWASP browser security headers to HTTP responses."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        request_headers = Headers(scope=scope)
        is_https = (
            scope.get("scheme") == "https"
            or request_headers.get("x-forwarded-proto", "").lower() == "https"
        )
        apply_csp = not path.startswith(_DOCS_PREFIXES)

        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_headers = MutableHeaders(scope=message)
                response_headers["X-Content-Type-Options"] = "nosniff"
                response_headers["X-Frame-Options"] = "DENY"
                response_headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
                response_headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
                response_headers["Cross-Origin-Opener-Policy"] = "same-origin"
                if apply_csp:
                    response_headers["Content-Security-Policy"] = _UI_CSP
                if is_https:
                    response_headers["Strict-Transport-Security"] = (
                        "max-age=31536000; includeSubDomains"
                    )
            await send(message)

        await self.app(scope, receive, send_with_security_headers)