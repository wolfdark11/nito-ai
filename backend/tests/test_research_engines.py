import json

import pytest
from fastapi import HTTPException

from app.agents.kali_evidence_import import AGENT_ID as KALI_AGENT_ID
from app.agents.registry import Agent, registry
from app.api.research import (
    generate_session_hypotheses,
    get_hypothesis_verification,
    get_session_research_loop_plan,
    get_session_site_map,
    import_kali_task_into_memory,
    run_hypothesis_debate,
    step_session_research_loop,
)
from app.core.database import database
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import EvidenceCreate, HypothesisCreate
from app.models.plan import ExecutionPlan
from app.models.research import KaliBridgeRequest
from app.models.task import TaskCreate
from app.services.browser_research import BrowserResearch
from app.services.investigation_memory import (
    ScopeViolationError,
    investigation_memory,
)
from app.services.kali_memory_bridge import kali_memory_bridge
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store
from app.services.research_engines import (
    DiscoveryEngine,
    EvidenceVerification,
    HypothesisDebate,
    HypothesisEngine,
    ResearchLoop,
)
from app.services.task_manager import task_manager


HOME_URL = "https://app.example.test/"
LOGIN_URL = "https://app.example.test/login"

HOME_HTML = """
<title>Support Portal</title>
<h1>Support</h1>
<a href="/login">Sign in</a>
<a href="/search?query=refund">Search</a>
<a href="/static/logo.txt">Logo</a>
<form action="/support/upload" method="POST">
  <input type="file" name="receipt">
  <input type="text" name="order_reference">
  <input type="hidden" name="csrf_token" value="x">
</form>
"""

LOGIN_HTML = """
<title>Sign in</title>
<form action="/login" method="POST">
  <input name="username">
  <input type="password" name="password">
</form>
"""

CLOSED_HTML = """
<title>Sign in</title>
<form action="/login" method="POST">
  <input name="username">
  <input type="password" name="password">
</form>
"""


@pytest.fixture
def allowed_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")


def _make_approved_session(plan_id: str) -> str:
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": plan_id,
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


@pytest.fixture
def session_id(allowed_scope):
    return _make_approved_session("research-engines-plan")


def _record(session_id: str, url: str, html: str) -> None:
    BrowserResearch().record_document(
        session_id,
        url=url,
        html=html,
        recorded_by="operator-1",
    )


def _seed_home(session_id: str) -> None:
    _record(session_id, HOME_URL, HOME_HTML)
    _record(session_id, LOGIN_URL, LOGIN_HTML)


def _hypothesis(session_id: str, **overrides):
    values = {
        "category": "authorization",
        "title": "Support uploads may lack access control",
        "rationale": "The support form accepts receipt uploads without a visible ownership check.",
        "confidence": 30,
    }
    values.update(overrides)
    return investigation_memory.create_hypothesis(
        session_id,
        HypothesisCreate.model_validate(values),
        created_by="operator-1",
    )


def test_discovery_builds_bounded_site_map_from_observations(session_id):
    _seed_home(session_id)

    site_map = DiscoveryEngine().build_site_map(session_id)

    assert [page.url for page in site_map.pages] == sorted([HOME_URL, LOGIN_URL])
    assert site_map.explored_paths == ["/", "/login"]
    assert [form for form in site_map.form_actions] == [LOGIN_URL, "https://app.example.test/support/upload"]
    assert site_map.unexplored_paths == ["/search", "/static/logo.txt"]
    areas = {area.area: area.paths for area in site_map.feature_areas}
    assert "/login" in areas["authentication"]
    assert "/support/upload" in areas["support"] or "/support/upload" in areas["upload"]

    with pytest.raises(LookupError):
        DiscoveryEngine().build_site_map("missing-session")


def test_hypothesis_generation_is_deterministic_unverified_and_deduplicated(session_id):
    _seed_home(session_id)
    engine = HypothesisEngine()

    result = engine.generate(session_id, created_by="operator-1")
    titles = {item.title for item in result.created}

    assert result.created
    assert all(item.status == "discovered" for item in result.created)
    assert all(item.created_by == "operator-1" for item in result.created)
    assert any("File upload at /support/upload" in title for title in titles)
    assert any("Authentication form at /login" in title for title in titles)
    assert any("may not verify request origin" in title for title in titles)
    assert any("Query parameter 'query' on /search" in title for title in titles)

    again = engine.generate(session_id, created_by="operator-2")
    assert again.created == []
    assert again.skipped_duplicates == len(result.created)


def test_debate_records_inferred_critiques_without_changing_status(session_id):
    _seed_home(session_id)
    hypothesis = _hypothesis(session_id, category="file_handling", title="Upload may allow unsafe files")
    debate = HypothesisDebate()

    result = debate.run(hypothesis.hypothesis_id, recorded_by="operator-2")
    specialists = {item.specialist for item in result.critiques}

    assert "file_reviewer" in specialists
    assert "evidence_skeptic" in specialists
    assert result.status == "discovered"
    assert result.disagreements
    assert all(item.stance == "context" for item in result.critiques)

    detail = investigation_memory.get_hypothesis(hypothesis.hypothesis_id)
    assert detail.status == "discovered"
    critique_evidence = [item for item in detail.evidence if item.content.get("source") == "hypothesis_debate"]
    assert critique_evidence
    assert all(item.provenance == "inferred" for item in critique_evidence)

    again = debate.run(hypothesis.hypothesis_id, recorded_by="operator-2")
    assert again.critiques == []

    investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        EvidenceCreate.model_validate(
            {
                "kind": "http_response",
                "stance": "contradicts",
                "provenance": "observed",
                "summary": "Server rejected the unsafe file type",
            }
        ),
        recorded_by="operator-2",
    )
    with_contradiction = debate.run(hypothesis.hypothesis_id, recorded_by="operator-2")
    assert any(item.stance == "contradicts" for item in with_contradiction.critiques)
    assert any("contradiction_reviewer" in text for text in with_contradiction.disagreements)

    with pytest.raises(LookupError):
        debate.run("missing-hypothesis", recorded_by="operator-2")


def test_verification_separates_observations_inferences_and_verified_findings(session_id):
    hypothesis = _hypothesis(session_id, title="Receipt access may lack ownership checks")
    verification = EvidenceVerification()

    empty = verification.summarize(hypothesis.hypothesis_id)
    assert empty.can_verify is False
    assert empty.verified_findings == []
    assert [flag.code for flag in empty.flags] == ["no_evidence"]

    investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        EvidenceCreate.model_validate(
            {
                "kind": "imported_finding",
                "stance": "supports",
                "provenance": "operator_supplied",
                "summary": "Operator reported a possible access-control gap",
            }
        ),
        recorded_by="operator-2",
    )
    supplied = verification.summarize(hypothesis.hypothesis_id)
    assert supplied.can_verify is False
    assert supplied.provenance_counts["operator_supplied"] == 1
    assert "operator_supplied_evidence_present" in {flag.code for flag in supplied.flags}

    DebateAndObserved = investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        EvidenceCreate.model_validate(
            {
                "kind": "http_response",
                "stance": "supports",
                "provenance": "observed",
                "summary": "Account B downloaded Account A's receipt",
            }
        ),
        recorded_by="operator-2",
    )
    assert DebateAndObserved.provenance == "observed"
    investigation_memory.update_status(hypothesis.hypothesis_id, "under_review", updated_by="operator-2")
    ready = verification.summarize(hypothesis.hypothesis_id)
    assert ready.can_verify is True
    assert ready.observations == ["Account B downloaded Account A's receipt"]

    investigation_memory.update_status(hypothesis.hypothesis_id, "verified", updated_by="operator-2")
    verified = verification.summarize(hypothesis.hypothesis_id)
    assert verified.verified_findings == ["Receipt access may lack ownership checks"]
    assert verified.can_verify is False

    investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        EvidenceCreate.model_validate(
            {
                "kind": "http_response",
                "stance": "contradicts",
                "provenance": "observed",
                "summary": "Access to the other receipt was denied",
            }
        ),
        recorded_by="operator-2",
    )
    flagged = verification.summarize(hypothesis.hypothesis_id)
    critical = {flag.code: flag.severity for flag in flagged.flags}
    assert critical["contradicting_evidence_present"] == "critical"

    with pytest.raises(LookupError):
        verification.summarize("missing-hypothesis")


def test_research_loop_observes_hypothesizes_debates_and_never_verifies(session_id):
    loop = ResearchLoop()

    assert loop.plan(session_id).stage == "observe"
    blocked = loop.step(session_id, principal="operator-1")
    assert blocked.action == "observe"
    assert blocked.outcome == "blocked"

    _seed_home(session_id)

    hypothesize = loop.step(session_id, principal="operator-1")
    assert hypothesize.action == "hypothesize"
    assert hypothesize.outcome == "action_taken"
    assert hypothesize.created_hypothesis_ids
    hypotheses = investigation_memory.list_hypotheses(session_id)
    assert {item.status for item in hypotheses} == {"discovered"}

    debated: list[str] = []
    for _ in range(len(hypotheses)):
        step = loop.step(session_id, principal="operator-1")
        assert step.action == "debate"
        assert step.outcome == "action_taken"
        assert step.critique_evidence_ids
        debated.append(step.hypothesis_id)
    assert len(set(debated)) == len(hypotheses)

    next_step = loop.step(session_id, principal="operator-1")
    assert next_step.action == "observe_next"
    assert next_step.target_url == "https://app.example.test/search"

    assert {item.status for item in investigation_memory.list_hypotheses(session_id)} == {"discovered"}


def test_research_loop_completes_when_no_unexplored_paths_remain(session_id):
    _record(session_id, LOGIN_URL, CLOSED_HTML)
    loop = ResearchLoop()

    assert loop.plan(session_id).stage == "hypothesize"
    first = loop.step(session_id, principal="operator-1")
    assert first.action == "hypothesize"
    for _ in range(len(first.created_hypothesis_ids)):
        step = loop.step(session_id, principal="operator-1")
        assert step.action == "debate"
    final = loop.step(session_id, principal="operator-1")
    assert final.action == "decide"
    assert final.outcome == "completed"
    assert "discovered" in final.detail
    assert loop.plan(session_id).stage == "decide"


def test_research_loop_pauses_on_inconsistent_verified_state(session_id):
    _record(session_id, LOGIN_URL, CLOSED_HTML)
    hypothesis = _hypothesis(session_id, title="Manual hypothesis waiting for review")
    HypothesisDebate().run(hypothesis.hypothesis_id, recorded_by="operator-1")
    with database.connect() as conn:
        conn.execute(
            "UPDATE investigation_hypotheses SET status = 'verified' WHERE hypothesis_id = ?",
            (hypothesis.hypothesis_id,),
        )

    step = ResearchLoop().step(session_id, principal="operator-2")

    assert step.action == "verify"
    assert step.outcome == "blocked"
    assert step.hypothesis_id == hypothesis.hypothesis_id
    assert step.verification is not None
    assert "verified_without_observed_support" in {
        flag.code for flag in step.verification.flags
    }


def _create_kali_task(result: dict | None, status: str = "completed", agent_id: str | None = KALI_AGENT_ID) -> str:
    if registry.get(KALI_AGENT_ID) is None:
        registry.register(Agent(id=KALI_AGENT_ID, name="Kali Import"))
    task = task_manager.create_task(
        TaskCreate(
            title="Import offline Kali security evidence",
            agent_id=agent_id,
            input={"parameters": {}},
        )
    )
    with database.connect() as conn:
        conn.execute(
            "UPDATE tasks SET status = ?, result = ? WHERE id = ?",
            (status, json.dumps(result) if result is not None else None, task.id),
        )
    return task.id


def _kali_result(target: str = "app.example.test") -> dict:
    return {
        "success": True,
        "summary": "Imported 2 offline security finding(s)",
        "output": {
            "audit_type": "kali_offline_evidence_import",
            "target": target,
            "source": "kali_offline_export",
            "source_tool": "zap-baseline",
            "collected_at": "2026-12-24T10:00:00Z",
            "findings": [
                {
                    "title": "Missing HSTS header",
                    "severity": "medium",
                    "description": "Response lacks Strict-Transport-Security",
                    "evidence": "GET / response headers",
                    "recommendation": "Add a long-lived HSTS policy",
                },
                {
                    "title": "Weak TLS configuration on login",
                    "severity": "high",
                    "description": "Login endpoint accepts deprecated TLS settings",
                    "evidence": "Scanner output line 12",
                    "recommendation": "Disable legacy protocols",
                },
            ],
        },
        "metadata": {},
    }


def test_kali_bridge_links_operator_supplied_evidence_and_stays_unverified(session_id):
    _seed_home(session_id)
    task_id = _create_kali_task(_kali_result())

    result = kali_memory_bridge.import_completed_task(session_id, task_id, recorded_by="operator-1")

    assert len(result.created) == 2
    assert result.created[0].status == "discovered"
    assert result.created[0].category == "configuration"
    assert result.target == "app.example.test"

    detail = investigation_memory.get_hypothesis(result.created[0].hypothesis_id)
    assert len(detail.evidence) == 1
    evidence = detail.evidence[0]
    assert evidence.provenance == "operator_supplied"
    assert evidence.kind == "imported_finding"
    assert evidence.stance == "supports"
    assert evidence.content["source_tool"] == "zap-baseline"

    investigation_memory.update_status(detail.hypothesis_id, "under_review", updated_by="operator-2")
    verification = EvidenceVerification().summarize(detail.hypothesis_id)
    assert verification.can_verify is False
    assert "operator_supplied_evidence_present" in {flag.code for flag in verification.flags}

    again = kali_memory_bridge.import_completed_task(session_id, task_id, recorded_by="operator-1")
    assert again.created == []
    assert again.skipped_duplicates == 2


def test_kali_bridge_rejects_wrong_agent_pending_task_and_out_of_scope_target(session_id, monkeypatch):
    task_id = _create_kali_task(_kali_result())
    wrong_agent_task = _create_kali_task(_kali_result(), agent_id=None)
    pending_task = _create_kali_task(_kali_result(), status="pending")

    with pytest.raises(ValueError, match="not a Kali"):
        kali_memory_bridge.import_completed_task(session_id, wrong_agent_task, recorded_by="operator-1")
    with pytest.raises(ValueError, match="not completed"):
        kali_memory_bridge.import_completed_task(session_id, pending_task, recorded_by="operator-1")
    with pytest.raises(LookupError, match="Task not found"):
        kali_memory_bridge.import_completed_task(session_id, "missing-task", recorded_by="operator-1")

    monkeypatch.setenv(SCOPE_ENV_VAR, "other.example.test")
    with pytest.raises(ScopeViolationError, match="outside the authorized"):
        kali_memory_bridge.import_completed_task(session_id, task_id, recorded_by="operator-1")
    with pytest.raises(LookupError):
        kali_memory_bridge.import_completed_task("missing-session", task_id, recorded_by="operator-1")


def test_research_api_maps_missing_resources_to_404(session_id):
    with pytest.raises(HTTPException) as exc:
        get_session_site_map("missing-session", principal="operator-1")
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        generate_session_hypotheses("missing-session", principal="operator-1")
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        run_hypothesis_debate("missing-hypothesis", principal="operator-1")
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        get_hypothesis_verification("missing-hypothesis", principal="operator-1")
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        get_session_research_loop_plan("missing-session", principal="operator-1")
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        step_session_research_loop("missing-session", principal="operator-1")
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        import_kali_task_into_memory(
            session_id,
            KaliBridgeRequest(task_id="missing-task"),
            principal="operator-1",
        )
    assert exc.value.status_code == 404


def test_research_routes_are_mounted_under_investigations():
    from app.main import app

    paths = set(app.openapi()["paths"])
    assert "/investigations/sessions/{session_id}/discovery" in paths
    assert "/investigations/sessions/{session_id}/hypotheses/generate" in paths
    assert "/investigations/hypotheses/{hypothesis_id}/debate" in paths
    assert "/investigations/hypotheses/{hypothesis_id}/verification" in paths
    assert "/investigations/sessions/{session_id}/research-loop" in paths
    assert "/investigations/sessions/{session_id}/research-loop/step" in paths
    assert "/investigations/sessions/{session_id}/imports/kali" in paths
