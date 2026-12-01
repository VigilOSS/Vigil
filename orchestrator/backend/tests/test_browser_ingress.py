from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from httpx import Headers
from starlette.websockets import WebSocketDisconnect

from app.config import settings
from app.main import app


@pytest.mark.parametrize("headers", [
    [("host", "other.example:18000")],
    [("host", "127.0.0.1:18000"), ("host", "localhost:18000")],
    [("host", "localhost:65536")],
    [("host", "localhost:")],
    [("host", "localhost:18000/")],
    [("host", "localhost:18000,other.example")],
    [("host", "other.example"), ("x-forwarded-host", "localhost:18000")],
])
def test_http_refuses_untrusted_or_ambiguous_host(client, headers):
    response = client.get("/healthz", headers=headers)

    assert response.status_code == 400
    assert response.json() == {"detail": "untrusted request host"}


def test_http_requires_host_before_routing():
    async def check():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:18000") as client:
            request = client.build_request("GET", "/healthz")
            del request.headers["host"]
            response = await client.send(request)
        assert response.status_code == 400

    asyncio.run(check())


@pytest.mark.parametrize("headers", [
    [("origin", "https://other.example")],
    [("origin", "null")],
    [("origin", "")],
    [("origin", "http://localhost:18030/")],
    [("origin", "http://localhost:18030"), ("origin", "https://other.example")],
    [("origin", "http://localhost:18030,https://other.example")],
    [("origin", "http://localhost:18000")],
    [("origin", "http://127.0.0.1:18030")],
    [("origin", "https://localhost:18030")],
    [("origin", "https://other.example"), ("forwarded", "host=other.example;proto=https")],
])
def test_http_refuses_cross_origin_opaque_or_ambiguous_browser_requests(client, headers):
    response = client.post("/healthz", headers=[("host", "localhost:18030"), *headers])

    assert response.status_code == 403
    assert response.json() == {"detail": "untrusted request origin"}


@pytest.mark.parametrize(("host", "origin"), [
    ("127.0.0.1:18000", None),
    ("127.0.0.2:18030", None),
    ("[::1]:18030", "http://[::1]:18030"),
    ("localhost:5173", "http://localhost:5173"),
    ("LOCALHOST", "http://localhost:80"),
])
def test_http_admits_local_cli_and_same_origin_browser(client, host, origin):
    headers = {"host": host}
    if origin is not None:
        headers["origin"] = origin

    assert client.get("/healthz", headers=headers).status_code == 200


def test_http_configured_proxy_origin_uses_public_authority_at_tls_termination(client, monkeypatch):
    monkeypatch.setitem(settings.__dict__, "orchestrator_public_url", "https://vigil.acme.example/vigil")
    headers = {"host": "vigil.acme.example", "origin": "https://vigil.acme.example"}

    assert client.get("/healthz", headers=headers).status_code == 200
    response = client.get("/healthz", headers={**headers, "host": "vigil.acme.example:9443"})
    assert response.status_code == 400
    response = client.get("/healthz", headers={**headers, "host": "127.0.0.1:18000", "x-forwarded-host": headers["host"]})
    assert response.status_code == 403
    response = client.get("/healthz", headers={**headers, "origin": "http://vigil.acme.example:443"})
    assert response.status_code == 403


@pytest.fixture
def stream_path(isolate_settings):
    key = "2026-11-01-120000-acme"
    folder = isolate_settings["engagements_dir"] / key
    folder.mkdir()
    (folder / "engagement.json").write_text(
        json.dumps({"key": key, "target": "https://acme.example"}), encoding="utf-8"
    )
    (folder / "scope.json").write_text(
        json.dumps({"hostname": "acme.example", "scope": ["acme.example"]}), encoding="utf-8"
    )
    return f"/ws/engagements/{key}"


@pytest.mark.parametrize(("host", "origin"), [
    ("localhost:18030", "http://localhost:18030"),
    ("localhost:5173", "http://localhost:5173"),
    ("[::1]:18030", "http://[::1]:18030"),
])
def test_websocket_accepts_the_active_local_ui_origin(client, stream_path, host, origin):
    with client.websocket_connect(stream_path, headers={"host": host, "origin": origin}) as socket:
        socket.send_text("ping")


@pytest.mark.parametrize("headers", [
    [("host", "other.example"), ("origin", "http://127.0.0.1:18000")],
    [("host", "127.0.0.1:18000"), ("origin", "http://127.0.0.1:18000"), ("origin", "null")],
    [("host", "127.0.0.1:18000"), ("origin", "null")],
    [("host", "127.0.0.1:18000")],
])
def test_websocket_refuses_untrusted_host_or_origin(client, stream_path, headers):
    with pytest.raises(WebSocketDisconnect) as refused:
        with client.websocket_connect(stream_path, headers=Headers(headers)):
            pytest.fail("received an unexpected WebSocket upgrade")

    assert refused.value.code == 1008


def test_websocket_accepts_configured_https_origin_with_its_public_host(client, stream_path, monkeypatch):
    monkeypatch.setitem(settings.__dict__, "orchestrator_public_url", "https://vigil.acme.example")
    with client.websocket_connect(stream_path, headers={"host": "vigil.acme.example", "origin": "https://vigil.acme.example"}) as socket:
        socket.send_text("ping")
