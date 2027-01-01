import threading
from datetime import datetime, timezone

import pytest

from app.active_testing.executor import ControlledHttpExecutor, RawHttpResponse
from app.active_testing.models import ActiveTestCreate, ActiveTestUpdate
from app.active_testing.policy import ActiveTestingPolicyGate
from app.active_testing.service import (
    ActiveTestAuthorizationError,
    ActiveTestEngine,
    ActiveTestStateError,
)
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
            "plan_id": "active-stage8-plan",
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
            summary="Observed page",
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
            summary="Observed response",
            content={"source": "passive_analysis"},
        ),
        recorded_by="operator-1",
    )
    return session_id, hypothesis.hypothesis_id


def _payload(session_id, hypothesis_id):
    return ActiveTestCreate.model_validate(
        {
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
            "timeout_seconds": 2,
            "max_response_bytes": 4096,
        }
    )


def _engine(transport):
    gate = ActiveTestingPolicyGate(resolver=lambda host: ["93.184.216.34"])
    return ActiveTestEngine(
        policy=gate, executor=ControlledHttpExecutor(policy=gate, transport=transport)
    )


def _approved(engine, session_id, hypothesis_id):
    test = engine.create_test(session_id, _payload(session_id, hypothesis_id), "operator-1")
    engine.submit_for_approval(test.test_id, "operator-1")
    return engine.approve_test(test.test_id, "operator-1")


def test_interrupted_running_run_recovers_to_blocked(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = _engine(lambda *args: RawHttpResponse(200, {}, b"ok"))
    test = _approved(engine, session_id, hypothesis_id)
    run = engine.store.claim_run(
        run_id="interrupted-run",
        test_id=test.test_id,
        principal="operator-1",
        max_concurrent=1,
        started_at=datetime.now(timezone.utc),
    )
    assert run.status == "running"
    count = engine.store.recover_interrupted_runs()
    assert count == 1
    assert engine.get_test(test.test_id).status == "blocked"
    assert engine.store.get_run("interrupted-run").status == "blocked"
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(test.test_id, "operator-1")


def test_concurrent_same_test_start_has_one_winner(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    started = threading.Event()
    release = threading.Event()

    def transport(method, url, headers, timeout, max_bytes):
        started.set()
        release.wait(2)
        return RawHttpResponse(200, {"server": "test"}, b"ok")

    engine = _engine(transport)
    test = _approved(engine, session_id, hypothesis_id)
    outcomes = []

    def start():
        try:
            outcomes.append(("ok", engine.run_test(test.test_id, "operator-1")["status"]))
        except Exception as exc:
            outcomes.append(("error", type(exc).__name__))

    first = threading.Thread(target=start)
    first.start()
    assert started.wait(1)
    second = threading.Thread(target=start)
    second.start()
    second.join(1)
    release.set()
    first.join(3)
    assert len(outcomes) == 2
    assert any(kind == "ok" for kind, _ in outcomes)
    assert any(kind == "error" for kind, _ in outcomes)
    assert len(engine.store.list_runs(test.test_id)) == 1


def test_overview_reports_scope_alerts_and_stats(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = _engine(
        lambda *args: RawHttpResponse(302, {"Location": "https://evil.example.test/"}, b"")
    )
    test = _approved(engine, session_id, hypothesis_id)
    engine.run_test(test.test_id, "operator-1")
    overview = engine.get_overview(session_id)
    assert overview["stats"]["scope_violations"] >= 1
    assert overview["scope_violations"]
    assert overview["stats"]["total_tests"] == 1
    assert overview["stats"]["total_runs"] == 1


def test_evidence_stays_linked_to_execution(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = _engine(lambda *args: RawHttpResponse(200, {"server": "test"}, b"ok"))
    test = _approved(engine, session_id, hypothesis_id)
    result = engine.run_test(test.test_id, "operator-1")
    request = engine.store.list_requests(test.test_id)[0]
    detail = investigation_memory.get_hypothesis(hypothesis_id)
    linked = [
        item
        for item in detail.evidence
        if item.observation_id == request.observation_id
        and item.content.get("run_id") == result["run_id"]
        and item.content.get("request_id") == request.request_id
        and item.content.get("test_id") == test.test_id
    ]
    assert linked
    assert all(item.provenance == "observed" for item in linked)
    assert detail.status == "discovered"


def test_all_active_testing_api_routes_require_operator_auth():
    from app.core.approval_auth import require_approval_principal
    from app.api.active_testing import router

    for route in router.routes:
        dependencies = [dep.call for dep in route.dependant.dependencies]
        assert require_approval_principal in dependencies


def test_definition_edit_after_approval_denied_even_for_operator(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = _engine(lambda *args: RawHttpResponse(200, {}, b"ok"))
    test = _approved(engine, session_id, hypothesis_id)
    payload = _payload(session_id, hypothesis_id).model_dump()
    payload.pop("session_id")
    payload["title"] = "Modified after approval"
    with pytest.raises(ActiveTestStateError):
        engine.update_test(test.test_id, ActiveTestUpdate.model_validate(payload), "operator-2")
    assert engine.get_test(test.test_id).title == "Validate security headers"
