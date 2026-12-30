import asyncio

import pytest
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.datastructures import Headers

from app.core.cors import configure_dashboard_cors, get_cors_origins


def test_cors_origins_are_normalized_and_deduplicated(monkeypatch):
    monkeypatch.setenv(
        "NITO_CORS_ORIGINS",
        " https://DASHBOARD.example.com/ , http://localhost:5173, "
        "https://dashboard.example.com:443, http://[::1]:8000 ",
    )

    assert get_cors_origins() == [
        "https://dashboard.example.com",
        "http://localhost:5173",
        "http://[::1]:8000",
    ]


def test_cors_origins_default_to_empty_allowlist(monkeypatch):
    monkeypatch.delenv("NITO_CORS_ORIGINS", raising=False)

    assert get_cors_origins() == []


@pytest.mark.parametrize(
    "value",
    [
        "*",
        "https://*.example.com",
        "https://user:password@example.com",
        "https://dashboard.example.com/app",
        "https://dashboard.example.com?debug=true",
        "https://dashboard.example.com#fragment",
        "https://dashboard.example.com:99999",
        "https://dashboard.example.com:",
        r"https://dashboard.example.com\evil.com",
        r"https://dashboard.example.com\@evil.com",
        "https://%65xample.com",
        "not-an-origin",
    ],
)
def test_cors_origins_reject_unsafe_or_invalid_values(monkeypatch, value):
    monkeypatch.setenv("NITO_CORS_ORIGINS", value)

    with pytest.raises(ValueError):
        get_cors_origins()


def test_plain_http_cors_origin_is_restricted_to_loopback(monkeypatch):
    monkeypatch.setenv("NITO_CORS_ORIGINS", "http://dashboard.example.com")

    with pytest.raises(ValueError, match="loopback"):
        get_cors_origins()


def test_dashboard_cors_middleware_allows_authenticated_actions_without_credentials(monkeypatch):
    monkeypatch.setenv("NITO_CORS_ORIGINS", "https://dashboard.example.com")
    app = FastAPI()

    configure_dashboard_cors(app)

    middleware = next(
        item for item in app.user_middleware if item.cls is CORSMiddleware
    )
    assert middleware.kwargs["allow_origins"] == [
        "https://dashboard.example.com"
    ]
    assert middleware.kwargs["allow_credentials"] is False
    assert middleware.kwargs["allow_methods"] == ["GET", "POST", "PATCH"]
    assert middleware.kwargs["allow_headers"] == [
        "X-Nito-Approval-Key",
        "Content-Type",
    ]


def _configured_cors_middleware(monkeypatch) -> CORSMiddleware:
    monkeypatch.setenv("NITO_CORS_ORIGINS", "https://dashboard.example.com")
    app = FastAPI()
    configure_dashboard_cors(app)
    item = next(
        entry for entry in app.user_middleware if entry.cls is CORSMiddleware
    )
    return CORSMiddleware(lambda scope, receive, send: None, **item.kwargs)


def _preflight_headers(
    *,
    origin: str = "https://dashboard.example.com",
    method: str = "POST",
    headers: str = "content-type, x-nito-approval-key",
) -> Headers:
    return Headers(
        {
            "origin": origin,
            "access-control-request-method": method,
            "access-control-request-headers": headers,
        }
    )


def test_cors_preflight_allows_dashboard_json_requests(monkeypatch):
    middleware = _configured_cors_middleware(monkeypatch)

    response = middleware.preflight_response(_preflight_headers())

    assert response.status_code == 200
    allowed = response.headers["access-control-allow-headers"].lower()
    assert "content-type" in allowed
    assert "x-nito-approval-key" in allowed
    assert response.headers["access-control-allow-origin"] == (
        "https://dashboard.example.com"
    )
    assert "access-control-allow-credentials" not in response.headers


def test_cors_preflight_rejects_unlisted_headers_methods_and_origins(monkeypatch):
    middleware = _configured_cors_middleware(monkeypatch)

    unexpected_header = middleware.preflight_response(
        _preflight_headers(headers="authorization")
    )
    unexpected_method = middleware.preflight_response(
        _preflight_headers(method="DELETE")
    )
    unexpected_origin = middleware.preflight_response(
        _preflight_headers(origin="https://evil.example.com")
    )

    assert unexpected_header.status_code == 400
    assert unexpected_method.status_code == 400
    assert unexpected_origin.status_code == 400


def test_dashboard_cors_middleware_is_not_installed_without_origins(monkeypatch):
    monkeypatch.delenv("NITO_CORS_ORIGINS", raising=False)
    app = FastAPI()

    configure_dashboard_cors(app)

    assert all(item.cls is not CORSMiddleware for item in app.user_middleware)



def _run_asgi_preflight(app, requested_method):
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "OPTIONS",
        "scheme": "https",
        "path": "/health",
        "raw_path": b"/health",
        "query_string": b"",
        "headers": [
            (b"origin", b"https://dashboard.example.com"),
            (b"access-control-request-method", requested_method.encode()),
            (b"access-control-request-headers", b"x-nito-approval-key,content-type"),
        ],
    }

    asyncio.run(app(scope, receive, send))
    return next(message for message in messages if message["type"] == "http.response.start")


def test_cors_preflight_allows_only_configured_operator_mutation_methods(monkeypatch):
    monkeypatch.setenv("NITO_CORS_ORIGINS", "https://dashboard.example.com")
    app = FastAPI()
    configure_dashboard_cors(app)
    asgi_app = app.build_middleware_stack()

    allowed = _run_asgi_preflight(asgi_app, "PATCH")
    allowed_headers = dict(allowed["headers"])

    assert allowed["status"] == 200
    assert allowed_headers[b"access-control-allow-origin"] == b"https://dashboard.example.com"
    assert b"PATCH" in allowed_headers[b"access-control-allow-methods"]
    assert b"POST" in allowed_headers[b"access-control-allow-methods"]
    assert b"access-control-allow-credentials" not in allowed_headers

    rejected = _run_asgi_preflight(asgi_app, "PUT")
    assert rejected["status"] == 400
