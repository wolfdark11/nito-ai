import pytest

from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import EvidenceCreate, HypothesisCreate, ObservationCreate
from app.models.plan import ExecutionPlan
from app.services.investigation_memory import investigation_memory
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store
from app.services.research_engines import ResearchLoop


URL = "https://app.example.test/missing"


@pytest.fixture
def allowed_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")


@pytest.fixture
def session_id(allowed_scope):
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "stage7-loop-passive-plan",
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
    return plan_session_store.create(plan.plan_id).session_id


def _page_observation(session_id: str):
    return investigation_memory.add_observation(
        session_id,
        ObservationCreate(
            kind="page",
            target="app.example.test",
            summary="Observed page without CSP at /missing",
            data={
                "url": URL,
                "title": "Missing headers",
                "headings": [],
                "form_count": 0,
                "links": [],
                "response_headers": {"x-test-header": "1"},
                "request_origin": None,
                "tls": None,
                "content_findings": [],
                "capture_version": 1,
            },
        ),
        recorded_by="operator-1",
    )


def _record_fixture_page(session_id: str):
    from app.services.browser_research import BrowserResearch

    return BrowserResearch().record_document(
        session_id,
        url=URL,
        html="<title>Missing headers</title><h1>Missing headers</h1>",
        recorded_by="operator-1",
        headers={"server": "nginx/1.18.0", "content-type": "text/html"},
    )


def test_loop_generates_and_verifies_passive_hypotheses_and_recovers(session_id):
    _record_fixture_page(session_id)
    loop = ResearchLoop()
    assert loop.plan(session_id).stage == "hypothesize"

    step = loop.step(session_id, principal="operator-1")
    assert step.action == "hypothesize"
    assert step.outcome == "action_taken"
    assert step.created_hypothesis_ids
    hypotheses = [
        investigation_memory.get_hypothesis(hypothesis_id)
        for hypothesis_id in step.created_hypothesis_ids
    ]
    assert all(item.origin == "passive-analysis" for item in hypotheses)
    assert all(item.status == "verified" for item in hypotheses)
    assert any(item.rule_id == "headers.missing_csp" for item in hypotheses)
    for item in hypotheses:
        assert item.verifications
        assert item.verifications[-1].verdict == "passed"
        citations = [
            evidence
            for evidence in item.evidence
            if isinstance(evidence.content, dict)
            and evidence.content.get("source") == "passive_analysis"
        ]
        assert citations
        assert all(evidence.observation_id for evidence in citations)

    restarted = ResearchLoop()
    plan = restarted.plan(session_id)
    assert plan.stage == "decide"
    assert "debate" not in plan.remaining_actions
    assert "verify" not in plan.remaining_actions
    final = restarted.step(session_id, principal="operator-2")
    assert final.action == "decide"
    assert final.outcome == "completed"
    assert "verified" in final.detail
    for item in hypotheses:
        reloaded = investigation_memory.get_hypothesis(item.hypothesis_id)
        assert reloaded.status == "verified"
        assert reloaded.verifications[-1].verdict == "passed"


def test_loop_verifies_discovered_passive_hypothesis_after_restart(session_id):
    observation = _page_observation(session_id)
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        HypothesisCreate(
            category="configuration",
            title="Possible missing CSP test case",
            description="Observed response lacks a CSP header.",
            rationale="Stored response headers have no content-security-policy.",
            required_evidence="Check response headers.",
            confidence=20,
        ),
        created_by="operator-1",
        rule_id="headers.missing_csp",
        origin="passive-analysis",
        fingerprint="stage7-loop-passive-fingerprint",
    )
    investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        EvidenceCreate(
            kind="http_response",
            stance="supports",
            provenance="observed",
            summary="Observed missing CSP header",
            observation_id=observation.observation_id,
            content={
                "source": "passive_analysis",
                "rule_id": "headers.missing_csp",
                "location": "header:content-security-policy",
                "excerpt": "absent",
            },
        ),
        recorded_by="operator-1",
    )

    first_instance = ResearchLoop()
    plan = first_instance.plan(session_id)
    assert plan.stage == "verify"
    assert "verify" in plan.remaining_actions

    restarted = ResearchLoop()
    step = restarted.step(session_id, principal="operator-2")
    assert step.action == "verify"
    assert step.outcome == "action_taken"
    assert step.hypothesis_id == hypothesis.hypothesis_id
    assert step.verification is not None
    assert step.verification.status == "verified"
    assert step.verification.verified_findings == [hypothesis.title]
    detail = investigation_memory.get_hypothesis(hypothesis.hypothesis_id)
    assert detail.status == "verified"
    assert detail.verifications[-1].verdict == "passed"
    assert detail.verifications[-1].checked_observation_ids == [
        observation.observation_id
    ]

    after_restart = ResearchLoop()
    assert after_restart.plan(session_id).stage == "decide"
    final = after_restart.step(session_id, principal="operator-2")
    assert final.action == "decide"
    assert final.outcome == "completed"
    reloaded = investigation_memory.get_hypothesis(hypothesis.hypothesis_id)
    assert reloaded.status == "verified"
    assert reloaded.verifications[-1].verdict == "passed"
