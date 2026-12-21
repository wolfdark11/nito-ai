import pytest
from fastapi import HTTPException

from app.core.approval_auth import require_approval_principal


STRONG_KEY = "nito-test-operator-key-32-bytes-minimum"
UNICODE_KEY = "nito-operator-🔐-credential-安全-key"


def test_approval_auth_requires_server_configuration(monkeypatch):
    monkeypatch.delenv("NITO_APPROVAL_KEY", raising=False)
    monkeypatch.delenv("NITO_APPROVAL_PRINCIPAL", raising=False)

    with pytest.raises(HTTPException) as exc:
        require_approval_principal("supplied-key")

    assert exc.value.status_code == 503


def test_approval_auth_rejects_weak_server_key(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", "short-key")
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")

    with pytest.raises(HTTPException) as exc:
        require_approval_principal(STRONG_KEY)

    assert exc.value.status_code == 503
    assert "32 UTF-8 bytes" in exc.value.detail


def test_approval_auth_rejects_blank_principal(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", STRONG_KEY)
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "   ")

    with pytest.raises(HTTPException) as exc:
        require_approval_principal(STRONG_KEY)

    assert exc.value.status_code == 503


def test_approval_auth_rejects_invalid_key(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", STRONG_KEY)
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")

    with pytest.raises(HTTPException) as exc:
        require_approval_principal("wrong-secret")

    assert exc.value.status_code == 401


def test_approval_auth_returns_configured_principal(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", STRONG_KEY)
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")

    assert require_approval_principal(STRONG_KEY) == "operator-1"


def test_approval_auth_supports_non_ascii_utf8_keys(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", UNICODE_KEY)
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")

    assert len(UNICODE_KEY.encode("utf-8")) >= 32
    assert require_approval_principal(UNICODE_KEY) == "operator-1"


def test_approval_auth_rejects_different_non_ascii_utf8_key(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", UNICODE_KEY)
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")

    with pytest.raises(HTTPException) as exc:
        require_approval_principal("nito-operator-🔑-credential-安全-key")

    assert exc.value.status_code == 401
