import pytest

from app.active_testing.executor import ControlledHttpExecutor, RawHttpResponse
from app.active_testing.models import (
    OPEN_REDIRECT_CANARY,
    REFLECT_XSS_CANARY,
    ActiveTestCreate,
)
from app.active_testing.modules import (
    MODULE_SPECS,
    ModuleInput,
    detect,
    evaluate,
    list_modules,
    verify,
)
from app.active_testing.policy import ActiveTestingPolicyGate
from app.active_testing.service import ActiveTestEngine
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import EvidenceCreate, HypothesisCreate, ObservationCreate
from app.models.plan import ExecutionPlan
from app.services.investigation_memory import investigation_memory
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


def _input(url="https://app.example.test/", status=200, headers=None, excerpt="", outcome="response_received"):
    return ModuleInput(
        target_url=url,
        method="GET",
        status_code=status,
        headers=headers or {},
        excerpt=excerpt,
        outcome=outcome,
    )


def test_all_modules_define_required_metadata():
    assert len(MODULE_SPECS) == 10
    modules = list_modules()
    assert {item["module_id"] for item in modules} == set(MODULE_SPECS)
    for module in modules:
        for field in (
            "detection_condition",
            "required_evidence",
            "false_positive_conditions",
            "scope_requirements",
            "execution_limits",
        ):
            assert module[field]
        assert module["max_requests"] in {1, 2}


@pytest.mark.parametrize(
    "category,inp",
    [
        ("security_headers", _input(headers={"server": "test"})),
        ("cors_misconfiguration", _input(headers={"access-control-allow-origin": "*"})),
        ("information_disclosure", _input(headers={"x-powered-by": "PHP/8.1"}, excerpt="Traceback (most recent call last):")),
        ("open_redirect", _input(status=302, headers={"location": OPEN_REDIRECT_CANARY})),
        ("csrf_configuration", _input(excerpt='<form method="post" action="/save"><input name="x"></form>')),
        ("cookie_security", _input(headers={"set-cookie": "sid=[REDACTED]; SameSite=None"})),
        ("tls_configuration", _input(headers={})),
        ("reflected_xss_indicator", _input(url=f"https://app.example.test/?q={REFLECT_XSS_CANARY}", excerpt=f"hello {REFLECT_XSS_CANARY}")),
        ("api_security_configuration", _input(headers={"content-type": "application/json"})),
        ("authz_observation", _input(status=401, headers={"www-authenticate": "Bearer"})),
    ],
)
def test_each_module_detects_and_independently_verifies(category, inp):
    detection = detect(category, inp)
    assert detection.detected is True
    assert detection.confidence > 0
    verification = verify(category, inp)
    assert verification.verification_status == "verified"
    result = evaluate(category, inp)
    assert result.detection_status == "detected"
    assert result.validation_status == "verified"
    assert result.validation_status != "confirmed"


def test_clean_responses_are_not_detected():
    headers = {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "permissions-policy": "geolocation=()",
        "strict-transport-security": "max-age=31536000",
        "content-type": "application/json",
        "cache-control": "no-store",
    }
    for category in (
        "security_headers",
        "cors_misconfiguration",
        "information_disclosure",
        "tls_configuration",
        "api_security_configuration",
    ):
        result = evaluate(category, _input(headers=headers))
        assert result.detection_status == "not_detected"
        assert result.validation_status == "not_detected"
    assert evaluate("authz_observation", _input(headers=headers)).detection_status == "not_detected"


def test_inconclusive_detection_remains_unverified():
    inp = _input(url="http://app.example.test/", headers={})
    result = evaluate("tls_configuration", inp)
    assert result.detection_status == "inconclusive"
    assert result.validation_status == "unverified"
    assert evaluate("reflected_xss_indicator", _input()).validation_status == "unverified"


def _workspace(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    monkeypatch.setenv("NITO_DNS_PINNING_ENABLED", "false")
    monkeypatch.setenv("NITO_ACTIVE_TESTING_ENABLED", "true")
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "active-stage5-plan",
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
            data={"url": "https://app.example.test/search", "fields": [{"name": "q", "type": "text"}]},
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


def test_canary_check_uses_two_bounded_requests_and_records_verification(monkeypatch):
    session_id, hypothesis_id = _workspace(monkeypatch)
    calls = []

    def transport(method, url, headers, timeout, max_bytes):
        calls.append(url)
        body = f"<html>result {REFLECT_XSS_CANARY}</html>" if "q=" in url else "<html>search</html>"
        return RawHttpResponse(200, {"content-type": "text/html"}, body.encode())

    gate = ActiveTestingPolicyGate(resolver=lambda host: ["93.184.216.34"])
    executor = ControlledHttpExecutor(policy=gate, transport=transport)
    engine = ActiveTestEngine(policy=gate, executor=executor)
    test = engine.create_test(
        session_id,
        ActiveTestCreate.model_validate(
            {
                "session_id": session_id,
                "hypothesis_id": hypothesis_id,
                "category": "reflected_xss_indicator",
                "title": "Check reflected input canary",
                "purpose": "Send one fixed benign canary in the approved parameter",
                "expected_impact": "Two read-only GET requests; no script or state change",
                "target_url": "https://app.example.test/search",
                "method": "GET",
                "parameter": "q",
                "request_limit": 2,
                "timeout_seconds": 2,
                "max_response_bytes": 4096,
            }
        ),
        "operator-1",
    )
    engine.submit_for_approval(test.test_id, "operator-1")
    engine.approve_test(test.test_id, "operator-1")
    result = engine.run_test(test.test_id, "operator-1")
    assert result["status"] == "completed"
    assert len(calls) == 2
    assert "q=" in calls[1]
    records = engine.store.list_requests(test.test_id)
    assert len(records) == 2
    assert records[1].detection_status == "detected"
    assert records[1].verification_status == "verified"
    assert records[1].module_details["validation_status"] == "verified"
    assert records[1].observation_id
