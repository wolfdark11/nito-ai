import threading
import time

import pytest

from app.active_testing.executor import (
    ActiveTestBudgetExceeded,
    ControlledHttpExecutor,
    RawHttpResponse,
)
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
            "plan_id": "active-stage4-plan",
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
            summary="Observed page",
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
        "timeout_seconds": 2,
        "max_response_bytes": 4096,
    }
    data.update(overrides)
    return ActiveTestCreate.model_validate(data)


def _engine_with_transport(transport):
    gate = ActiveTestingPolicyGate(resolver=lambda host: ["93.184.216.34"])
    executor = ControlledHttpExecutor(policy=gate, transport=transport)
    return ActiveTestEngine(policy=gate, executor=executor)


def _approved_test(engine, session_id, hypothesis_id, **overrides):
    test = engine.create_test(
        session_id, _payload(session_id, hypothesis_id, **overrides), "operator-1"
    )
    engine.submit_for_approval(test.test_id, "operator-1")
    return engine.approve_test(test.test_id, "operator-1")


def test_controlled_get_records_redacted_evidence(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    calls = []

    def transport(method, url, headers, timeout, max_bytes):
        calls.append((method, url, headers))
        return RawHttpResponse(
            200,
            {
                "Content-Type": "text/html",
                "Set-Cookie": "session=supersecretcookie; HttpOnly; Secure; SameSite=Lax",
                "X-Secret": "supersecret",
            },
            b"<html>body secret=supersecretvalue</html>",
        )

    engine = _engine_with_transport(transport)
    test = _approved_test(engine, session_id, hypothesis_id)
    result = engine.run_test(test.test_id, "operator-1")
    assert result["status"] == "completed"
    assert result["run_status"] == "completed"
    assert result["request_count"] == 1
    assert len(calls) == 1
    assert calls[0][0] == "GET"
    assert calls[0][1] == "https://app.example.test/"
    assert "Cookie" not in calls[0][2]
    assert "Authorization" not in calls[0][2]

    requests = engine.store.list_requests(test.test_id)
    assert len(requests) == 1
    record = requests[0]
    assert record.observation_id
    assert record.outcome == "response_received"
    assert "supersecretcookie" not in record.response_headers["set-cookie"]
    assert "HttpOnly" in record.response_headers["set-cookie"]
    assert record.response_headers["x-secret"] == "[REDACTED]"
    assert "supersecretvalue" not in record.response_excerpt
    assert "supersecret" not in record.response_headers.get("set-cookie", "")

    detail = investigation_memory.get_hypothesis(hypothesis_id)
    active_evidence = [
        item for item in detail.evidence if item.content.get("source") == "active_testing"
    ]
    assert active_evidence
    assert any(item.provenance == "observed" for item in active_evidence)
    assert any(item.observation_id == record.observation_id for item in active_evidence)


def test_budget_limit_is_enforced_before_extra_requests(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    calls = []

    def transport(method, url, headers, timeout, max_bytes):
        calls.append(url)
        return RawHttpResponse(200, {}, b"ok")

    class ExtraRequestExecutor(ControlledHttpExecutor):
        def build_requests(self, test):
            return [(test.target_url, "GET"), (test.target_url, "HEAD")]

    gate = ActiveTestingPolicyGate(resolver=lambda host: ["93.184.216.34"])
    executor = ExtraRequestExecutor(policy=gate, transport=transport)
    engine = ActiveTestEngine(policy=gate, executor=executor)
    test = _approved_test(engine, session_id, hypothesis_id, request_limit=1, method="GET")
    result = engine.run_test(test.test_id, "operator-1")
    assert calls == []
    assert result["status"] == "blocked"
    assert result["stop_reason"] == "request_budget_exceeded"


def test_request_timeout_marks_run_blocked(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)

    def transport(method, url, headers, timeout, max_bytes):
        time.sleep(0.3)
        return RawHttpResponse(200, {}, b"late")

    engine = _engine_with_transport(transport)
    test = _approved_test(engine, session_id, hypothesis_id, timeout_seconds=0.05)
    result = engine.run_test(test.test_id, "operator-1")
    assert result["status"] == "blocked"
    assert result["stop_reason"] == "request_timeout"


def test_cancellation_during_execution_stops_run(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    holder = {}

    def transport(method, url, headers, timeout, max_bytes):
        holder["engine"].cancel_test(holder["test_id"], "operator-1")
        return RawHttpResponse(200, {}, b"ok")

    engine = _engine_with_transport(transport)
    holder["engine"] = engine
    test = _approved_test(engine, session_id, hypothesis_id)
    holder["test_id"] = test.test_id
    result = engine.run_test(test.test_id, "operator-1")
    assert result["status"] == "cancelled"
    assert result["run_status"] == "cancelled"
    assert any(
        item.action == "run_cancelled" for item in engine.list_audit(test.test_id)
    )


def test_concurrency_limit_and_duplicate_execution(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    started = threading.Event()
    release = threading.Event()

    def transport(method, url, headers, timeout, max_bytes):
        if url.endswith("/slow"):
            started.set()
            release.wait(2)
        return RawHttpResponse(200, {}, b"ok")

    engine = _engine_with_transport(transport)
    first = _approved_test(engine, session_id, hypothesis_id, target_url="https://app.example.test/slow")
    second = _approved_test(engine, session_id, hypothesis_id)
    results = {}

    def run_first():
        results["first"] = engine.run_test(first.test_id, "operator-1")

    thread = threading.Thread(target=run_first)
    thread.start()
    assert started.wait(1)
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(first.test_id, "operator-1")
    with pytest.raises(ActiveTestStateError):
        engine.run_test(second.test_id, "operator-1")
    release.set()
    thread.join(3)
    assert results["first"]["status"] == "completed"


def test_redirect_out_of_scope_blocks_without_following(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    calls = []

    def transport(method, url, headers, timeout, max_bytes):
        calls.append(url)
        return RawHttpResponse(
            302, {"Location": "https://evil.example.test/next"}, b""
        )

    engine = _engine_with_transport(transport)
    test = _approved_test(engine, session_id, hypothesis_id)
    result = engine.run_test(test.test_id, "operator-1")
    assert result["status"] == "blocked"
    assert result["stop_reason"] == "redirect_out_of_scope"
    assert len(calls) == 1
    assert engine.store.list_requests(test.test_id)[0].outcome == "blocked_scope_redirect"
    assert any(item.action == "scope_violation" for item in engine.list_audit(test.test_id))


def test_in_scope_redirect_is_observed_and_not_followed(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    calls = []

    def transport(method, url, headers, timeout, max_bytes):
        calls.append(url)
        return RawHttpResponse(
            302, {"Location": "https://app.example.test/next"}, b""
        )

    engine = _engine_with_transport(transport)
    test = _approved_test(engine, session_id, hypothesis_id)
    result = engine.run_test(test.test_id, "operator-1")
    assert result["status"] == "completed"
    assert len(calls) == 1
    assert engine.store.list_requests(test.test_id)[0].outcome == "redirect_observed"


def test_emergency_stop_blocks_start(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = _engine_with_transport(lambda *args: RawHttpResponse(200, {}, b"ok"))
    test = _approved_test(engine, session_id, hypothesis_id)
    engine.engage_emergency_stop("operator-1")
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(test.test_id, "operator-1")
    assert engine.get_test(test.test_id).status == "approved"
