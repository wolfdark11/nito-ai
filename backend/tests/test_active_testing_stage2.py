import pytest

from app.active_testing.models import ActiveTestCreate
from app.active_testing.policy import (
    ActiveTestingPolicyGate,
    PolicyDeniedError,
)
from app.active_testing.service import (
    ActiveTestAuthorizationError,
    ActiveTestEngine,
)
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import EvidenceCreate, HypothesisCreate, ObservationCreate
from app.models.plan import ExecutionPlan
from app.services.investigation_memory import investigation_memory
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


def _setup_workspace(monkeypatch, *, enabled=True):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    monkeypatch.setenv("NITO_DNS_PINNING_ENABLED", "false")
    monkeypatch.setenv("NITO_ACTIVE_TESTING_ENABLED", "true" if enabled else "false")
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "active-stage2-plan",
            "goal": "Review an authorized web application",
            "authorized_scope": "app.example.test only",
            "authorization_confirmed": True,
            "steps": [
                {
                    "id": "headers",
                    "title": "Review security headers",
                    "action": "web_security_headers",
                }
            ],
        }
    )
    plan_store.create(plan)
    plan_store.approve(
        plan.plan_id, approved_by="operator-1", approval_note="Scope confirmed"
    )
    session_id = plan_session_store.create(plan.plan_id).session_id
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        HypothesisCreate(
            category="configuration",
            title="Missing security header",
            rationale="Observed page lacks a security header",
        ),
        created_by="operator-1",
    )
    observation = investigation_memory.add_observation(
        session_id,
        ObservationCreate(
            kind="page",
            target="app.example.test",
            summary="Observed app.example.test page",
            data={"url": "https://app.example.test/", "response_headers": {"server": "test"}},
        ),
        recorded_by="operator-1",
    )
    investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        EvidenceCreate(
            observation_id=observation.observation_id,
            kind="http_response",
            stance="supports",
            provenance="observed",
            summary="Observed response headers",
            content={"source": "passive_analysis"},
        ),
        recorded_by="operator-1",
    )
    return session_id, hypothesis.hypothesis_id


def _payload(session_id, hypothesis_id, **overrides):
    data = {
        "session_id": session_id,
        "hypothesis_id": hypothesis_id,
        "category": "security_headers",
        "title": "Validate security headers",
        "purpose": "Confirm missing headers with a bounded GET request",
        "expected_impact": "One read-only request; no state change",
        "target_url": "https://app.example.test/",
        "method": "GET",
        "parameter": None,
        "request_limit": 1,
        "timeout_seconds": 5,
        "max_response_bytes": 4096,
    }
    data.update(overrides)
    return ActiveTestCreate.model_validate(data)


def test_disabled_by_default_fails_closed(monkeypatch):
    session_id, hypothesis_id = _setup_workspace(monkeypatch, enabled=False)
    engine = ActiveTestEngine()
    with pytest.raises(ActiveTestAuthorizationError):
        engine.create_test(session_id, _payload(session_id, hypothesis_id), "operator-1")


def test_out_of_scope_and_traversal_rejected(monkeypatch):
    session_id, hypothesis_id = _setup_workspace(monkeypatch)
    engine = ActiveTestEngine()
    for url in (
        "https://outside.example.test/",
        "https://app.example.test/../admin",
        "https://app.example.test/%2e%2e/admin",
    ):
        with pytest.raises(ActiveTestAuthorizationError):
            engine.create_test(
                session_id,
                _payload(session_id, hypothesis_id, target_url=url),
                "operator-1",
            )


def test_redirect_scope_enforcement(monkeypatch):
    session_id, hypothesis_id = _setup_workspace(monkeypatch)
    gate = ActiveTestingPolicyGate(resolver=lambda host: ["93.184.216.34"])
    engine = ActiveTestEngine(policy=gate)
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    allowed = gate.validate_redirect(
        test, "https://app.example.test/next", "operator-1"
    )
    assert allowed == "https://app.example.test/next"
    with pytest.raises(PolicyDeniedError) as exc_info:
        gate.validate_redirect(test, "https://evil.example.test/", "operator-1")
    assert exc_info.value.reason == "redirect_out_of_scope"
    audit = gate.store.list_audit(test_id=test.test_id)
    assert any(item.action == "scope_violation" for item in audit)


def test_private_address_destination_denied(monkeypatch):
    session_id, hypothesis_id = _setup_workspace(monkeypatch)
    monkeypatch.setenv("NITO_DNS_PINNING_ENABLED", "true")
    gate = ActiveTestingPolicyGate(resolver=lambda host: ["127.0.0.1"])
    engine = ActiveTestEngine(policy=gate)
    with pytest.raises(ActiveTestAuthorizationError) as exc_info:
        engine.create_test(
            session_id, _payload(session_id, hypothesis_id), "operator-1"
        )
    assert "destination_address_denied" in str(exc_info.value)


def test_emergency_stop_blocks_and_is_audited(monkeypatch):
    session_id, hypothesis_id = _setup_workspace(monkeypatch)
    engine = ActiveTestEngine()
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    engine.submit_for_approval(test.test_id, "operator-1")
    engine.approve_test(test.test_id, "operator-1")
    engine.engage_emergency_stop("operator-1")
    assert engine.emergency_stop_status()["emergency_stop"] is True
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(test.test_id, "operator-1")
    audit = engine.list_audit()
    assert any(item.action == "emergency_stop" for item in audit)
    engine.clear_emergency_stop("operator-1")
    assert engine.emergency_stop_status()["emergency_stop"] is False


def test_cancellation_prevents_execution(monkeypatch):
    session_id, hypothesis_id = _setup_workspace(monkeypatch)
    engine = ActiveTestEngine()
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    engine.submit_for_approval(test.test_id, "operator-1")
    engine.approve_test(test.test_id, "operator-1")
    engine.cancel_test(test.test_id, "operator-1")
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(test.test_id, "operator-1")


def test_authorization_decisions_are_recorded(monkeypatch):
    session_id, hypothesis_id = _setup_workspace(monkeypatch)
    engine = ActiveTestEngine()
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    audit = engine.list_audit(test.test_id)
    decisions = [item for item in audit if item.action == "authorization_decision"]
    assert decisions
    assert any(item.decision == "allow" for item in decisions)
    with pytest.raises(ActiveTestAuthorizationError):
        engine.create_test(
            session_id,
            _payload(session_id, hypothesis_id, target_url="https://evil.example.test/"),
            "operator-1",
        )
    denied = [
        item
        for item in engine.list_audit()
        if item.action == "authorization_decision" and item.decision == "deny"
    ]
    assert any(item.detail.get("reason") == "target_out_of_scope" for item in denied)


def test_method_and_missing_parameter_rules(monkeypatch):
    session_id, hypothesis_id = _setup_workspace(monkeypatch)
    engine = ActiveTestEngine()
    with pytest.raises(ValueError):
        _payload(session_id, hypothesis_id, method="POST")
    with pytest.raises(ActiveTestAuthorizationError) as exc_info:
        engine.create_test(
            session_id,
            _payload(
                session_id,
                hypothesis_id,
                category="open_redirect",
                parameter=None,
            ),
            "operator-1",
        )
    assert "approved_parameter_required" in str(exc_info.value)
