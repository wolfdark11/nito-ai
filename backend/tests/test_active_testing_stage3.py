from datetime import timedelta

import pytest

from app.active_testing.models import ActiveTestCreate, ActiveTestUpdate
from app.active_testing.service import (
    ActiveTestAuthorizationError,
    ActiveTestEngine,
    ActiveTestStateError,
    now_utc,
)
from app.core.database import database
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import EvidenceCreate, HypothesisCreate, ObservationCreate
from app.models.plan import ExecutionPlan
from app.services.investigation_memory import investigation_memory
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


@pytest.fixture
def workspace(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    monkeypatch.setenv("NITO_DNS_PINNING_ENABLED", "false")
    monkeypatch.setenv("NITO_ACTIVE_TESTING_ENABLED", "true")
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "active-stage3-plan",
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
            data={"url": "https://app.example.test/", "response_headers": {}},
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
            summary="Observed response",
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
        "purpose": "Confirm missing headers with one bounded GET request",
        "expected_impact": "Read-only request; no state change",
        "target_url": "https://app.example.test/",
        "method": "GET",
        "parameter": None,
        "request_limit": 1,
        "timeout_seconds": 5,
        "max_response_bytes": 4096,
    }
    data.update(overrides)
    return ActiveTestCreate.model_validate(data)


def test_proposal_shows_target_limits_and_restrictions(workspace):
    session_id, hypothesis_id = workspace
    engine = ActiveTestEngine()
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    engine.submit_for_approval(test.test_id, "operator-1")
    proposal = engine.get_proposal(test.test_id)
    assert proposal.test.target_url == "https://app.example.test/"
    assert proposal.test.purpose
    assert proposal.test.expected_impact
    assert proposal.restrictions["max_requests"] == 1
    assert proposal.restrictions["redirects_followed"] is False
    assert proposal.restrictions["no_state_change"] is True
    assert proposal.approval_required is True
    assert proposal.approved is False
    engine.approve_test(test.test_id, "operator-1")
    assert engine.get_proposal(test.test_id).approved is True


def test_modified_definition_requires_fresh_approval(workspace):
    session_id, hypothesis_id = workspace
    engine = ActiveTestEngine()
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    engine.submit_for_approval(test.test_id, "operator-1")
    engine.approve_test(test.test_id, "operator-1")
    payload = _payload(session_id, hypothesis_id, title="Changed").model_dump()
    payload.pop("session_id")
    with pytest.raises(ActiveTestStateError):
        engine.update_test(
            test.test_id, ActiveTestUpdate.model_validate(payload), "operator-1"
        )


def test_tampered_definition_after_approval_is_rejected(workspace):
    session_id, hypothesis_id = workspace
    engine = ActiveTestEngine()
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    engine.submit_for_approval(test.test_id, "operator-1")
    engine.approve_test(test.test_id, "operator-1")
    with database.connect() as conn:
        conn.execute(
            "UPDATE active_tests SET target_url = ? WHERE test_id = ?",
            ("https://app.example.test/admin", test.test_id),
        )
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(test.test_id, "operator-1")


def test_expired_approval_is_rejected(workspace):
    session_id, hypothesis_id = workspace
    engine = ActiveTestEngine()
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    engine.submit_for_approval(test.test_id, "operator-1")
    engine.approve_test(test.test_id, "operator-1")
    with database.connect() as conn:
        conn.execute(
            "UPDATE active_tests SET approval_expires_at = ? WHERE test_id = ?",
            ((now_utc() - timedelta(hours=1)).isoformat(), test.test_id),
        )
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(test.test_id, "operator-1")


def test_dual_control_requires_distinct_approver(workspace, monkeypatch):
    session_id, hypothesis_id = workspace
    monkeypatch.setenv("NITO_ACTIVE_TESTING_REQUIRE_DUAL_CONTROL", "true")
    engine = ActiveTestEngine()
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    engine.submit_for_approval(test.test_id, "operator-1")
    with pytest.raises(ActiveTestAuthorizationError):
        engine.approve_test(test.test_id, "operator-1")
    approved = engine.approve_test(test.test_id, "operator-2")
    assert approved.approved_by == "operator-2"


def test_ai_style_payload_cannot_set_status_or_approval(workspace):
    session_id, hypothesis_id = workspace
    raw = _payload(session_id, hypothesis_id).model_dump()
    raw["status"] = "approved"
    raw["approved_by"] = "ai-agent"
    with pytest.raises(ValueError):
        ActiveTestCreate.model_validate(raw)


def test_approval_identity_and_timestamp_are_traceable(workspace):
    session_id, hypothesis_id = workspace
    engine = ActiveTestEngine()
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    engine.submit_for_approval(test.test_id, "operator-1")
    approved = engine.approve_test(test.test_id, "operator-reviewer")
    approval = engine.store.latest_approval(test.test_id)
    assert approval is not None
    assert approval.principal == "operator-reviewer"
    assert approval.plan_digest == test.plan_digest
    assert approval.created_at == approved.approved_at
    assert approved.approval_expires_at > approved.approved_at
