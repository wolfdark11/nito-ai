import pytest
from fastapi import HTTPException

from app.core.approval_auth import require_approval_principal


def test_approval_auth_requires_server_configuration(monkeypatch):
    monkeypatch.delenv("NITO_APPROVAL_KEY", raising=False)
    monkeypatch.delenv("NITO_APPROVAL_PRINCIPAL", raising=False)

    with pytest.raises(HTTPException) as exc:
        require_approval_principal("supplied-key")

    assert exc.value.status_code == 503


def test_approval_auth_rejects_invalid_key(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", "expected-secret")
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")

    with pytest.raises(HTTPException) as exc:
        require_approval_principal("wrong-secret")

    assert exc.value.status_code == 401


def test_approval_auth_returns_configured_principal(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", "expected-secret")
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")

    assert require_approval_principal("expected-secret") == "operator-1"
