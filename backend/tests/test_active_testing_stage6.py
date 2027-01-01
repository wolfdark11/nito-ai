import pytest

from app.active_testing.executor import ControlledHttpExecutor, RawHttpResponse
from app.active_testing.models import ActiveTestCreate, REFLECT_XSS_CANARY
from app.active_testing.policy import ActiveTestingPolicyGate
from app.active_testing.service import ActiveTestEngine
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import EvidenceCreate, HypothesisCreate, ObservationCreate
from app.models.plan import ExecutionPlan
from app.services.investigation_memory import investigation_memory
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


def _setup(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    monkeypatch.setenv("NITO_DNS_PINNING_ENABLED", "false")
    monkeypatch.setenv("NITO_ACTIVE_TESTING_ENABLED", "true")
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "active-stage6-plan",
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
    plan_store.approve(plan.plan_id, approved_by="operator-1", approval_note="Scope confirmed")
    session_id = plan_session_store.create(plan.plan_id).session_id
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        HypothesisCreate(
            category="input_validation",
            title="Reflected input",
            rationale="Observed input parameter",
        ),
        created_by="operator-1",
    )
    observation = investigation_memory.add_observation(
        session_id,
        ObservationCreate(
            kind="form",
            target="app.example.test",
            summary="Observed search form",
            data={"url": "https://app.example.test/search"},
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
            summary="Observed search form",
            content={"source": "passive_analysis"},
        ),
        recorded_by="operator-1",
    )
    return session_id, hypothesis.hypothesis_id


def _payload(session_id, hypothesis_id, category="security_headers", **overrides):
    data = {
        "session_id": session_id,
        "hypothesis_id": hypothesis_id,
        "category": category,
        "title": "Validate observed issue",
        "purpose": "Run one bounded non-destructive check",
        "expected_impact": "Read-only request; no state change",
        "target_url": "https://app.example.test/",
        "method": "GET",
        "parameter": None,
        "request_limit": 1,
        "timeout_seconds": 2,
        "max_response_bytes": 4096,
    }
    data.update(overrides)
    return ActiveTestCreate.model_validate(data)


def _engine(transport):
    gate = ActiveTestingPolicyGate(resolver=lambda host: ["93.184.216.34"])
    return ActiveTestEngine(
        policy=gate, executor=ControlledHttpExecutor(policy=gate, transport=transport)
    )


def _approve(engine, test):
    engine.submit_for_approval(test.test_id, "operator-1")
    return engine.approve_test(test.test_id, "operator-1")


def test_verified_module_result_records_observation_evidence_and_verification(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = _engine(lambda *args: RawHttpResponse(200, {"server": "test"}, b"<html></html>"))
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    _approve(engine, test)
    result = engine.run_test(test.test_id, "operator-1")
    assert result["status"] == "completed"
    detail = investigation_memory.get_hypothesis(hypothesis_id)
    validation = [
        item for item in detail.evidence
        if item.content.get("source") == "active_testing_validation"
    ]
    assert validation
    assert all(item.provenance == "observed" for item in validation)
    assert all(item.observation_id for item in validation)
    assert any(item.stance == "supports" for item in validation)
    assert any(
        item.verifier == "active-testing-verifier" and item.verdict == "passed"
        for item in detail.verifications
    )
    # Operator review gate stays in control: hypothesis status is not auto-verified.
    assert detail.status == "discovered"


def test_clean_result_records_contradicting_observed_evidence(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    headers = {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "permissions-policy": "geolocation=()",
        "strict-transport-security": "max-age=31536000",
    }
    engine = _engine(lambda *args: RawHttpResponse(200, headers, b"<html></html>"))
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    _approve(engine, test)
    result = engine.run_test(test.test_id, "operator-1")
    assert result["status"] == "completed"
    detail = investigation_memory.get_hypothesis(hypothesis_id)
    validation = [
        item for item in detail.evidence
        if item.content.get("source") == "active_testing_validation"
    ]
    assert validation
    assert validation[0].stance == "contradicts"
    assert validation[0].provenance == "observed"
    assert any(
        item.verifier == "active-testing-verifier" and item.verdict == "failed"
        for item in detail.verifications
    )
    assert detail.status == "discovered"


def test_retest_creates_new_draft_and_preserves_history(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = _engine(lambda *args: RawHttpResponse(200, {"server": "test"}, b"ok"))
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id), "operator-1"
    )
    _approve(engine, test)
    first = engine.run_test(test.test_id, "operator-1")
    assert first["status"] == "completed"
    original_requests = engine.store.list_requests(test.test_id)
    assert len(original_requests) == 1

    retest = engine.retest_test(test.test_id, "operator-1")
    assert retest.status == "draft"
    assert retest.parent_test_id == test.test_id
    assert retest.test_id != test.test_id
    assert engine.get_test(test.test_id).status == "completed"
    assert len(engine.store.list_requests(test.test_id)) == len(original_requests)
    assert engine.store.latest_approval(retest.test_id) is None
    assert any(item.action == "retest_created" for item in engine.list_audit(retest.test_id))
