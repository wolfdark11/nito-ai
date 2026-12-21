import pytest
from fastapi import HTTPException

from app.core.approval_auth import (
    operator_auth_is_configured,
    require_approval_principal,
)


STRONG_KEY = "nito-test-operator-key-32-bytes-minimum"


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
    assert "32 ASCII bytes" in exc.value.detail


def test_approval_auth_rejects_non_ascii_server_key(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", "nito-operator-🔐-credential-安全-key")
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")

    with pytest.raises(HTTPException) as exc:
        require_approval_principal("nito-operator-key-32-bytes-minimum")

    assert exc.value.status_code == 503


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


def test_approval_auth_rejects_non_ascii_supplied_key(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", STRONG_KEY)
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")

    with pytest.raises(HTTPException) as exc:
        require_approval_principal("nito-operator-🔐-credential")

    assert exc.value.status_code == 401



def test_operator_auth_configuration_probe_matches_key_requirements(monkeypatch):
    monkeypatch.setenv("NITO_APPROVAL_KEY", STRONG_KEY)
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")
    assert operator_auth_is_configured() is True

    monkeypatch.setenv("NITO_APPROVAL_KEY", "short")
    assert operator_auth_is_configured() is False
