import pytest

from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import EvidenceCreate, HypothesisCreate, ObservationCreate
from app.models.plan import ExecutionPlan
from app.services.investigation_memory import investigation_memory
from app.services.passive_analysis import PassiveAnalysisEngine
from app.services.passive_verifier import passive_verifier
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store
from app.services.research_engines import EvidenceVerification, ResearchLoop


LOGIN_URL = "https://app.example.test/login"
LOGIN_HTML = """
<title>Sign in</title>
<form action="/login" method="POST">
  <input name="username">
  <input type="password" name="password">
</form>
"""


@pytest.fixture
def allowed_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")


@pytest.fixture
def session_id(allowed_scope):
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "stage7-verification-plan",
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


def _observation(session_id: str, summary: str = "Observed response headers"):
    return investigation_memory.add_observation(
        session_id,
        ObservationCreate(
            kind="page",
            target="app.example.test",
            summary=summary,
            data={
                "url": LOGIN_URL,
                "status_code": 200,
                "response_headers": {"x-test-header": "1"},
                "request_origin": None,
                "tls": None,
                "content_findings": [],
            },
        ),
        recorded_by="operator-1",
    )


def _hypothesis(session_id: str, title: str = "Login may lack protection"):
    return investigation_memory.create_hypothesis(
        session_id,
        HypothesisCreate(
            category="authentication",
            title=title,
            description="Observed login form.",
            rationale="Login form has only username and password fields.",
            required_evidence="Check server-side protections.",
            confidence=20,
        ),
        created_by="operator-1",
    )


def _evidence(
    hypothesis_id: str,
    *,
    provenance: str,
    stance: str = "supports",
    summary: str,
    observation_id: str | None = None,
    content: dict | None = None,
):
    return investigation_memory.add_evidence(
        hypothesis_id,
        EvidenceCreate(
            kind="http_response",
            stance=stance,
            provenance=provenance,
            summary=summary,
            observation_id=observation_id,
            content=content or {},
        ),
        recorded_by="operator-2",
    )


def test_summary_separates_linked_observations_claims_and_inferences(session_id):
    observation = _observation(session_id)
    hypothesis = _hypothesis(session_id)
    _evidence(
        hypothesis.hypothesis_id,
        provenance="observed",
        summary="Observed login form HTML",
        observation_id=observation.observation_id,
    )
    _evidence(
        hypothesis.hypothesis_id,
        provenance="observed",
        summary="Operator typed observed claim without citation",
    )
    _evidence(
        hypothesis.hypothesis_id,
        provenance="operator_supplied",
        summary="Imported scanner finding",
    )
    _evidence(
        hypothesis.hypothesis_id,
        provenance="inferred",
        summary="Reviewer thinks login lacks limits",
        stance="context",
    )

    summary = EvidenceVerification().summarize(hypothesis.hypothesis_id)
    checks = {check.summary: check for check in summary.evidence_checks}

    assert summary.linked_observations == ["Observed login form HTML"]
    assert summary.unlinked_observations == [
        "Operator typed observed claim without citation"
    ]
    assert summary.operator_claims == ["Imported scanner finding"]
    assert summary.inferences == ["Reviewer thinks login lacks limits"]
    assert summary.verified_findings == []
    assert summary.observations == [
        "Observed login form HTML",
        "Operator typed observed claim without citation",
    ]
    assert checks["Observed login form HTML"].classification == "observation"
    assert checks["Observed login form HTML"].observation_state == "linked"
    assert (
        checks["Operator typed observed claim without citation"].classification
        == "unlinked_observation_claim"
    )
    assert checks["Operator typed observed claim without citation"].observation_state == "unlinked"
    assert checks["Imported scanner finding"].classification == "operator_claim"
    assert checks["Reviewer thinks login lacks limits"].classification == "inference"
    codes = {flag.code for flag in summary.flags}
    assert "observed_evidence_without_linked_observation" in codes
    assert "operator_supplied_evidence_present" in codes
    assert "inferred_evidence_present" in codes
    assert "unsupported_by_observed_evidence" not in codes


def test_observed_contradiction_blocks_verification_but_inferred_does_not(session_id):
    observation = _observation(session_id)
    hypothesis = _hypothesis(session_id)
    _evidence(
        hypothesis.hypothesis_id,
        provenance="observed",
        summary="Observed login form HTML",
        observation_id=observation.observation_id,
    )
    _evidence(
        hypothesis.hypothesis_id,
        provenance="inferred",
        stance="contradicts",
        summary="contradiction_reviewer: rate limiting may exist",
    )
    investigation_memory.update_status(
        hypothesis.hypothesis_id, "under_review", updated_by="operator-1"
    )
    inferred_only = EvidenceVerification().summarize(hypothesis.hypothesis_id)
    assert inferred_only.can_verify is True
    assert inferred_only.inferred_contradictions == [
        "contradiction_reviewer: rate limiting may exist"
    ]
    assert inferred_only.substantiated_contradictions == []
    inferred_codes = {flag.code for flag in inferred_only.flags}
    assert "inferred_contradiction_present" in inferred_codes
    assert "contradicting_evidence_present" not in inferred_codes

    _evidence(
        hypothesis.hypothesis_id,
        provenance="observed",
        stance="contradicts",
        summary="Server returned 429 after repeated attempts",
    )
    blocked = EvidenceVerification().summarize(hypothesis.hypothesis_id)
    assert blocked.can_verify is False
    assert blocked.substantiated_contradictions == [
        "Server returned 429 after repeated attempts"
    ]
    blocking_codes = {flag.code: flag.severity for flag in blocked.flags}
    assert blocking_codes["contradicting_evidence_present"] == "warning"
    assert blocked.linked_observations == ["Observed login form HTML"]
    assert blocked.verified_findings == []

    with pytest.raises(ValueError, match="contradicting"):
        investigation_memory.update_status(
            hypothesis.hypothesis_id, "verified", updated_by="operator-1"
        )
    assert (
        investigation_memory.get_hypothesis(hypothesis.hypothesis_id).status
        == "under_review"
    )


def test_verified_requires_linked_support_for_full_confidence(session_id):
    hypothesis = _hypothesis(session_id)
    _evidence(
        hypothesis.hypothesis_id,
        provenance="observed",
        summary="Operator typed observed claim without citation",
    )
    investigation_memory.update_status(
        hypothesis.hypothesis_id, "under_review", updated_by="operator-1"
    )
    ready = EvidenceVerification().summarize(hypothesis.hypothesis_id)
    assert ready.can_verify is True
    codes = {flag.code for flag in ready.flags}
    assert "observed_evidence_without_linked_observation" in codes

    investigation_memory.update_status(
        hypothesis.hypothesis_id, "verified", updated_by="operator-1"
    )
    verified = EvidenceVerification().summarize(hypothesis.hypothesis_id)
    assert verified.verified_findings == [hypothesis.title]
    verified_codes = {flag.code for flag in verified.flags}
    assert "verified_without_linked_observation" in verified_codes
    assert "verified_without_observed_support" not in verified_codes


def test_research_loop_pauses_on_substantiated_contradiction(session_id):
    observation = _observation(session_id)
    hypothesis = _hypothesis(session_id)
    _evidence(
        hypothesis.hypothesis_id,
        provenance="observed",
        summary="Observed login form HTML",
        observation_id=observation.observation_id,
    )
    _evidence(
        hypothesis.hypothesis_id,
        provenance="observed",
        stance="contradicts",
        summary="Server returned 429 after repeated attempts",
    )
    investigation_memory.update_status(
        hypothesis.hypothesis_id, "under_review", updated_by="operator-1"
    )

    loop = ResearchLoop()
    plan = loop.plan(session_id)
    assert plan.stage == "debate"
    assert "verify" in plan.remaining_actions
    debate = loop.step(session_id, principal="operator-2")
    assert debate.action == "debate"
    step = loop.step(session_id, principal="operator-2")
    assert step.action == "verify"
    assert step.outcome == "blocked"
    assert step.hypothesis_id == hypothesis.hypothesis_id
    assert step.verification is not None
    assert "contradicting_evidence_present" in {
        flag.code for flag in step.verification.flags
    }
    assert (
        investigation_memory.get_hypothesis(hypothesis.hypothesis_id).status
        == "under_review"
    )


def test_passive_verifier_returns_inconclusive_on_external_contradiction(session_id):
    observation = _observation(session_id)
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        HypothesisCreate(
            category="configuration",
            title="Possible missing CSP test case",
            description="Observed response lacks CSP header.",
            rationale="Stored response headers have no content-security-policy.",
            required_evidence="Check headers",
            confidence=10,
        ),
        created_by="operator-1",
        rule_id="headers.missing_csp",
        origin="passive-analysis",
        fingerprint="stage7-passive-contradiction",
    )
    _evidence(
        hypothesis.hypothesis_id,
        provenance="observed",
        summary="Missing CSP header citation",
        observation_id=observation.observation_id,
        content={
            "source": "passive_analysis",
            "rule_id": "headers.missing_csp",
            "location": "header:content-security-policy",
            "excerpt": "absent",
        },
    )
    _evidence(
        hypothesis.hypothesis_id,
        provenance="observed",
        stance="contradicts",
        summary="Proxy adds a CSP header for production traffic",
    )

    outcome = passive_verifier.verify(hypothesis.hypothesis_id)
    assert outcome.verdict == "inconclusive"
    assert "contradicting evidence" in outcome.summary
    assert outcome.checked_observation_ids == (observation.observation_id,)

    result = PassiveAnalysisEngine().verify_hypothesis(
        hypothesis.hypothesis_id, recorded_by="operator-2"
    )
    assert result.verdict == "inconclusive"
    assert result.status == "needs_evidence"
    detail = investigation_memory.get_hypothesis(hypothesis.hypothesis_id)
    assert detail.status == "needs_evidence"
    assert detail.verifications[-1].verdict == "inconclusive"
