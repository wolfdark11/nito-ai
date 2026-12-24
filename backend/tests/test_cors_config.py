import pytest

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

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


def test_dashboard_cors_middleware_allows_only_operator_methods_without_credentials(monkeypatch):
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
    assert middleware.kwargs["allow_headers"] == ["X-Nito-Approval-Key", "Content-Type"]


def test_dashboard_cors_middleware_is_not_installed_without_origins(monkeypatch):
    monkeypatch.delenv("NITO_CORS_ORIGINS", raising=False)
    app = FastAPI()

    configure_dashboard_cors(app)

    assert all(item.cls is not CORSMiddleware for item in app.user_middleware)



def test_cors_preflight_allows_only_configured_operator_mutation_methods(monkeypatch):
    monkeypatch.setenv("NITO_CORS_ORIGINS", "https://dashboard.example.com")
    app = FastAPI()
    configure_dashboard_cors(app)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    client = TestClient(app)
    allowed = client.options(
        "/health",
        headers={
            "Origin": "https://dashboard.example.com",
            "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "x-nito-approval-key,content-type",
        },
    )

    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "https://dashboard.example.com"
    assert "PATCH" in allowed.headers["access-control-allow-methods"]
    assert "POST" in allowed.headers["access-control-allow-methods"]
    assert allowed.headers.get("access-control-allow-credentials") is None

    rejected = client.options(
        "/health",
        headers={
            "Origin": "https://dashboard.example.com",
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "x-nito-approval-key",
        },
    )
    assert rejected.status_code == 400
