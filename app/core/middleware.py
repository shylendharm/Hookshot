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