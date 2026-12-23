import pytest

from app.core.cors import get_cors_origins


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
