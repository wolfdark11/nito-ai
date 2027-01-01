import sqlite3
import pytest
from fastapi import HTTPException

from app.active_testing.models import ActiveTestCreate, ActiveTestUpdate
from app.active_testing.service import (
    ActiveTestAuthorizationError,
    ActiveTestEngine,
    ActiveTestStateError,
)
from app.core.database import database
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import EvidenceCreate, HypothesisCreate, ObservationCreate
from app.models.plan import ExecutionPlan
from app.services.investigation_memory import investigation_memory
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


@pytest.fixture
def scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test,www.app.example.test")
    monkeypatch.setenv("NITO_DNS_PINNING_ENABLED", "false")
    monkeypatch.setenv("NITO_ACTIVE_TESTING_ENABLED", "true")


@pytest.fixture
def setup(scope):
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "active-stage1-plan",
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
        plan.plan_id,
        approved_by="operator-1",
        approval_note="Reviewed ownership and authorized scope",
    )
    session_id = plan_session_store.create(plan.plan_id).session_id
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        HypothesisCreate(
            category="configuration",
            title="Missing security header",
            description="Observed page lacks a security header",
            rationale="Passive observation reported missing header",
            required_evidence="Response headers",
            confidence=50,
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


def _create(engine, setup, **overrides):
    session_id, hypothesis_id = setup
    payload = {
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
    payload.update(overrides)
    return ActiveTestCreate.model_validate(payload)


def test_definition_lifecycle_and_audit(setup):
    engine = ActiveTestEngine()
    created = engine.create_test(setup[0], _create(engine, setup), "operator-1")
    assert created.status == "draft"
    assert created.definition_version == 1
    assert created.plan_digest

    update_payload = _create(engine, setup, title="Updated proposal").model_dump()
    update_payload.pop("session_id")
    updated = engine.update_test(
        created.test_id,
        ActiveTestUpdate.model_validate(update_payload),
        "operator-1",
    )
    assert updated.definition_version == 2
    assert updated.title == "Updated proposal"

    submitted = engine.submit_for_approval(created.test_id, "operator-1")
    assert submitted.status == "pending_approval"
    with pytest.raises(ActiveTestStateError):
        changed_payload = _create(engine, setup, title="Changed after submit").model_dump()
        changed_payload.pop("session_id")
        engine.update_test(
            created.test_id,
            ActiveTestUpdate.model_validate(changed_payload),
            "operator-1",
        )

    approved = engine.approve_test(created.test_id, "operator-1")
    assert approved.status == "approved"
    assert approved.approved_by == "operator-1"
    assert approved.approval_expires_at is not None

    audit = engine.list_audit(created.test_id)
    actions = [item.action for item in audit]
    assert "definition_created" in actions
    assert "definition_updated" in actions
    assert "submitted_for_approval" in actions
    assert "approved" in actions
    assert "authorization_decision" in actions


def test_execution_requires_explicit_approval(setup):
    engine = ActiveTestEngine()
    created = engine.create_test(setup[0], _create(engine, setup), "operator-1")
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(created.test_id, "operator-1")
    engine.submit_for_approval(created.test_id, "operator-1")
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(created.test_id, "operator-1")
    approved = engine.approve_test(created.test_id, "operator-1")
    assert approved.status == "approved"


def test_invalid_transitions_and_cancel(setup):
    engine = ActiveTestEngine()
    created = engine.create_test(setup[0], _create(engine, setup), "operator-1")
    with pytest.raises(ActiveTestAuthorizationError):
        engine.approve_test(created.test_id, "operator-1")
    cancelled = engine.cancel_test(created.test_id, "operator-1")
    assert cancelled.status == "cancelled"
    with pytest.raises(ActiveTestStateError):
        engine.submit_for_approval(created.test_id, "operator-1")
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(created.test_id, "operator-1")


def test_reject_records_decision_and_cancels(setup):
    engine = ActiveTestEngine()
    created = engine.create_test(setup[0], _create(engine, setup), "operator-1")
    engine.submit_for_approval(created.test_id, "operator-1")
    rejected = engine.reject_test(created.test_id, "operator-1")
    assert rejected.status == "cancelled"
    assert rejected.rejected_by == "operator-1"
    approval = engine.store.latest_approval(created.test_id)
    assert approval is not None and approval.decision == "rejected"


def test_out_of_scope_target_rejected(setup):
    engine = ActiveTestEngine()
    with pytest.raises(ActiveTestAuthorizationError):
        engine.create_test(
            setup[0],
            _create(engine, setup, target_url="https://outside.example.test/"),
            "operator-1",
        )


def test_definition_requires_observed_support(scope):
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "active-stage1-no-evidence",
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
            title="Unsupported hypothesis",
            rationale="No cited evidence yet",
        ),
        created_by="operator-1",
    )
    payload = _create(None, (session_id, hypothesis.hypothesis_id), target_url="https://app.example.test/")
    with pytest.raises(ActiveTestAuthorizationError):
        ActiveTestEngine().create_test(session_id, payload, "operator-1")


def test_audit_and_approval_records_immutable(setup):
    engine = ActiveTestEngine()
    created = engine.create_test(setup[0], _create(engine, setup), "operator-1")
    engine.submit_for_approval(created.test_id, "operator-1")
    engine.approve_test(created.test_id, "operator-1")
    with database.connect() as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE active_test_audit SET action = 'tampered'")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM active_test_approvals")


def test_api_requires_operator_authentication(setup, monkeypatch):
    from app.core.approval_auth import require_approval_principal
    from app.main import app

    monkeypatch.setenv("NITO_APPROVAL_KEY", "k" * 32)
    monkeypatch.setenv("NITO_APPROVAL_PRINCIPAL", "operator-1")
    with pytest.raises(HTTPException) as exc_info:
        require_approval_principal(None)
    assert exc_info.value.status_code == 401
    assert require_approval_principal("k" * 32) == "operator-1"

    from app.api.active_testing import router as active_router

    assert active_router.routes
    for route in active_router.routes:
        dependencies = [dep.call for dep in route.dependant.dependencies]
        assert require_approval_principal in dependencies
