import json

import pytest
from fastapi import HTTPException

from app.api.passive_hypotheses import verify_passive_hypothesis
from app.core.scope import SCOPE_ENV_VAR
from app.models.plan import ExecutionPlan
from app.services.browser_research import BrowserResearch
from app.services.investigation_memory import investigation_memory
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store
from app.services.research_engines import EvidenceVerification, HypothesisEngine


HOME_URL = "https://app.example.test/"
LOGIN_URL = "https://app.example.test/login"
HOME_HTML = """
<title>Support Portal</title>
<h1>Support</h1>
<a href="/login">Sign in</a>
<a href="/search?query=refund">Search</a>
<a href="/admin/users">Admin</a>
<form action="/support/upload" method="POST">
  <input type="file" name="receipt">
  <input type="text" name="order_reference">
  <input type="hidden" name="csrf_token" value="x">
</form>
<form action="/billing/checkout" method="POST">
  <input type="number" name="price">
  <input type="text" name="coupon">
</form>
"""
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
            "plan_id": "legacy-citation-plan",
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


def _record(session_id: str, url: str, html: str) -> None:
    BrowserResearch().record_document(
        session_id, url=url, html=html, recorded_by="operator-1"
    )


def test_legacy_hypotheses_cite_originating_observations(session_id):
    _record(session_id, HOME_URL, HOME_HTML)
    _record(session_id, LOGIN_URL, LOGIN_HTML)

    result = HypothesisEngine().generate(session_id, created_by="operator-1")
    assert result.created
    rule_ids = {item.rule_id for item in result.created}
    assert {
        "legacy.file_upload",
        "legacy.auth_form",
        "legacy.post_form_no_csrf_token",
        "legacy.client_controlled_field",
        "legacy.sensitive_path.authorization",
        "legacy.query_parameter",
    }.issubset(rule_ids)

    observations = {
        obs.observation_id: obs
        for obs in investigation_memory.list_observations(
            session_id, limit=100, offset=0
        )
    }
    for hypothesis in result.created:
        assert hypothesis.origin == "legacy-hypothesis-engine"
        assert hypothesis.rule_id.startswith("legacy.")
        assert hypothesis.status == "discovered"
        assert hypothesis.fingerprint
        detail = investigation_memory.get_hypothesis(hypothesis.hypothesis_id)
        assert detail is not None
        citations = [
            evidence
            for evidence in detail.evidence
            if isinstance(evidence.content, dict)
            and evidence.content.get("source") == "legacy_hypothesis"
        ]
        assert citations, hypothesis.title
        for evidence in citations:
            assert evidence.provenance == "observed"
            assert evidence.stance == "supports"
            assert evidence.kind == "http_response"
            assert evidence.observation_id in observations
            cited_observation = observations[evidence.observation_id]
            assert cited_observation.session_id == session_id
            assert evidence.content["rule_id"] == hypothesis.rule_id
            assert evidence.content["location"]
            assert evidence.content["excerpt"]
            assert evidence.content["page_url"]
        assert detail.verifications == []
        summary = EvidenceVerification().summarize(hypothesis.hypothesis_id)
        assert summary.verified_findings == []


def test_legacy_hypothesis_evidence_matches_rule_source(session_id):
    _record(session_id, HOME_URL, HOME_HTML)
    _record(session_id, LOGIN_URL, LOGIN_HTML)
    result = HypothesisEngine().generate(session_id, created_by="operator-1")
    by_rule = {}
    for hypothesis in result.created:
        by_rule.setdefault(hypothesis.rule_id, hypothesis)

    upload = investigation_memory.get_hypothesis(
        by_rule["legacy.file_upload"].hypothesis_id
    )
    upload_citation = next(
        ev for ev in upload.evidence if ev.content.get("source") == "legacy_hypothesis"
    )
    upload_observation = investigation_memory.get_observation(
        upload_citation.observation_id
    )
    assert upload_observation is not None
    assert upload_observation.kind == "form"
    assert upload_citation.content["location"] == "form:POST /support/upload"

    sensitive = investigation_memory.get_hypothesis(
        by_rule["legacy.sensitive_path.authorization"].hypothesis_id
    )
    sensitive_citation = next(
        ev
        for ev in sensitive.evidence
        if ev.content.get("source") == "legacy_hypothesis"
    )
    sensitive_observation = investigation_memory.get_observation(
        sensitive_citation.observation_id
    )
    assert sensitive_observation is not None
    assert sensitive_observation.kind == "page"
    assert sensitive_observation.data["url"] == HOME_URL
    assert "/admin/users" in sensitive_citation.content["excerpt"]

    query = investigation_memory.get_hypothesis(
        by_rule["legacy.query_parameter"].hypothesis_id
    )
    query_citation = next(
        ev for ev in query.evidence if ev.content.get("source") == "legacy_hypothesis"
    )
    assert query_citation.content["location"] == "link:/search?query"
    assert "query=refund" in query_citation.content["excerpt"]


def test_legacy_hypotheses_deduplicate_by_fingerprint(session_id):
    _record(session_id, HOME_URL, HOME_HTML)
    _record(session_id, LOGIN_URL, LOGIN_HTML)
    engine = HypothesisEngine()
    first = engine.generate(session_id, created_by="operator-1")
    assert first.created
    count_before = len(
        investigation_memory.list_hypotheses(session_id, limit=100, offset=0)
    )
    evidence_before = sum(
        len(investigation_memory.get_hypothesis(item.hypothesis_id).evidence)
        for item in first.created
    )
    second = engine.generate(session_id, created_by="operator-2")
    assert second.created == []
    assert second.skipped_duplicates == len(first.created)
    count_after = len(
        investigation_memory.list_hypotheses(session_id, limit=100, offset=0)
    )
    evidence_after = sum(
        len(investigation_memory.get_hypothesis(item.hypothesis_id).evidence)
        for item in first.created
    )
    assert count_after == count_before
    assert evidence_after == evidence_before


def test_legacy_hypotheses_are_not_accepted_by_passive_verifier(session_id):
    _record(session_id, LOGIN_URL, LOGIN_HTML)
    created = HypothesisEngine().generate(session_id, created_by="operator-1")
    assert created.created
    with pytest.raises(HTTPException) as exc:
        verify_passive_hypothesis(
            created.created[0].hypothesis_id, principal="operator-2"
        )
    assert exc.value.status_code == 400
    detail = investigation_memory.get_hypothesis(created.created[0].hypothesis_id)
    assert detail.status == "discovered"
    assert json.loads(json.dumps(detail.model_dump(mode="json")))
