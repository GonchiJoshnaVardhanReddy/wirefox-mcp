"""Authenticated Streamable HTTP transport."""

from __future__ import annotations

import hmac
import logging
import time
from collections import deque

import uvicorn
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from wirefox.core.config import Settings
from wirefox.core.errors import ConfigurationError
from wirefox.server.app import create_server

log = logging.getLogger(__name__)


class BearerAuthMiddleware:
    """Require a constant-time-checked bearer token for every HTTP request."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        provided = headers.get("authorization", "").encode("utf-8", errors="replace")
        if not hmac.compare_digest(provided, self.expected):
            response = JSONResponse(
                {"error": "unauthorized", "detail": "A valid Bearer token is required."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


class RateLimitMiddleware:
    """Sliding-window per-process HTTP rate limit enforcing http_rate_limit_per_minute."""

    def __init__(self, app: ASGIApp, limit_per_minute: int) -> None:
        self.app = app
        self.limit = max(1, limit_per_minute)
        self._timestamps: deque[float] = deque()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        now = time.monotonic()
        cutoff = now - 60.0
        while self._timestamps and self._timestamps[0] <= cutoff:
            self._timestamps.popleft()
        if len(self._timestamps) >= self.limit:
            response = JSONResponse(
                {"error": "rate_limited", "detail": "HTTP request rate limit exceeded."},
                status_code=429,
                headers={"Retry-After": "60"},
            )
            await response(scope, receive, send)
            return
        self._timestamps.append(now)
        await self.app(scope, receive, send)


def _transport_security(settings: Settings) -> TransportSecuritySettings:
    hosts = set()
    for host in settings.allowed_host_list:
        fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
        hosts.add(fmt)
        hosts.add(f"{fmt}:*")
    bind_host = f"[{settings.mcp_http_host}]" if ":" in settings.mcp_http_host and not settings.mcp_http_host.startswith("[") else settings.mcp_http_host
    hosts.add(f"{bind_host}:{settings.mcp_http_port}")
    origins = [item.strip() for item in settings.mcp_allowed_origins.split(",") if item.strip()]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=sorted(hosts),
        allowed_origins=origins,
    )


def create_http_app(settings: Settings) -> Starlette:
    if not settings.mcp_http_auth_token.get_secret_value() and not settings.allow_insecure_http:
        raise ConfigurationError(
            "Streamable HTTP requires WIREFOX_MCP_HTTP_AUTH_TOKEN. "
            "Set a strong token, or set WIREFOX_ALLOW_INSECURE_HTTP=true only for isolated local testing."
        )
    server = create_server()
    app = server.streamable_http_app(
        streamable_http_path=settings.mcp_http_path,
        host=settings.mcp_http_host,
        max_request_body_size=min(settings.http_max_response_bytes, 16 * 1024 * 1024),
        transport_security=_transport_security(settings),
    )
    token = settings.mcp_http_auth_token.get_secret_value()
    if settings.http_rate_limit_per_minute > 0:
        app.add_middleware(RateLimitMiddleware, limit_per_minute=settings.http_rate_limit_per_minute)
    if token:
        app.add_middleware(BearerAuthMiddleware, token=token)
    else:
        log.warning(
            "http_auth_disabled",
            extra={"reason": "WIREFOX_ALLOW_INSECURE_HTTP is enabled and no token is configured"},
        )
    return app


async def run_http(settings: Settings) -> None:
    app = create_http_app(settings)
    config = uvicorn.Config(
        app,
        host=settings.mcp_http_host,
        port=settings.mcp_http_port,
        log_level=settings.log_level.lower(),
        access_log=settings.environment != "test",
    )
    server = uvicorn.Server(config)
    log.info(
        "http_listening",
        extra={
            "host": settings.mcp_http_host,
            "port": settings.mcp_http_port,
            "path": settings.mcp_http_path,
            "auth": bool(settings.mcp_http_auth_token.get_secret_value()),
        },
    )
    await server.serve()
