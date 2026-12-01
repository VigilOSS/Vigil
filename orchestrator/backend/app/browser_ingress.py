"""Validate the request authority and browser origin before routing."""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from urllib.parse import urlsplit

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .config import settings

_AUTHORITY = re.compile(r"(?:\[(?P<ipv6>[a-fA-F0-9:.]+)\]|(?P<name>[a-zA-Z0-9.-]+))(?::(?P<port>[0-9]{1,5}))?")
_DEFAULT_PORTS = {"http": 80, "https": 443}
_WEB_SOCKET_SCHEMES = {"ws": "http", "wss": "https"}
Origin = tuple[str, str, int]


def _authority(value: str) -> tuple[str, int | None] | None:
    match = _AUTHORITY.fullmatch(value)
    if match is None:
        return None
    port = int(match["port"]) if match["port"] is not None else None
    if port is not None and not 1 <= port <= 65535:
        return None
    if match["ipv6"] is not None:
        try:
            host = ipaddress.IPv6Address(match["ipv6"]).compressed
        except ValueError:
            return None
    else:
        host = match["name"].lower()
    return host, port


def _origin(scheme: str, authority: str) -> Origin | None:
    default_port = _DEFAULT_PORTS.get(scheme)
    parsed = _authority(authority)
    if default_port is None or parsed is None:
        return None
    host, port = parsed
    return scheme, host, port if port is not None else default_port


@lru_cache(maxsize=8)
def _public_origin(public_url: str) -> Origin | None:
    try:
        parsed = urlsplit(public_url)
    except ValueError:
        return None
    return _origin(parsed.scheme, parsed.netloc)


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _refusal(scope: Scope, websocket: bool) -> tuple[int, str] | None:
    headers = Headers(scope=scope)
    host_headers = headers.getlist("host")
    authority = _authority(host_headers[0]) if len(host_headers) == 1 else None
    if authority is None:
        return 400, "untrusted request host"
    host, port = authority

    public = _public_origin(settings.orchestrator_public_url)
    # TLS may terminate at a proxy. Require its original public Host without
    # treating forwarded headers as proof of a different request authority.
    public_match = public is not None and (
        host, port if port is not None else _DEFAULT_PORTS[public[0]]
    ) == public[1:]
    local = _loopback(host)
    if not local and not public_match:
        return 400, "untrusted request host"

    origin_headers = headers.getlist("origin")
    if not origin_headers and not websocket:
        return None
    if len(origin_headers) == 1:
        scheme, _, value = origin_headers[0].partition("://")
        browser_origin = _origin(scheme, value)
        if browser_origin is not None:
            if public_match and browser_origin == public:
                return None
            # Direct loopback and Vite use the actual UI authority, including
            # any custom port, even when the backend has an advertised URL.
            scope_scheme = scope.get("scheme", "ws" if websocket else "http")
            request_scheme = _WEB_SOCKET_SCHEMES.get(scope_scheme, scope_scheme)
            if local and browser_origin == _origin(request_scheme, host_headers[0]):
                return None
    return 403, "untrusted request origin"


class BrowserIngressMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        transport = scope["type"]
        if transport in {"http", "websocket"}:
            refusal = _refusal(scope, transport == "websocket")
            if refusal is not None:
                status, detail = refusal
                if transport == "websocket":
                    await send({"type": "websocket.close", "code": 1008, "reason": detail})
                else:
                    await JSONResponse({"detail": detail}, status_code=status)(scope, receive, send)
                return
        await self.app(scope, receive, send)
