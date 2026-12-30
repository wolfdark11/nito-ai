import json
from pathlib import Path

import pytest

from app.core.database import database
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import EvidenceCreate, HypothesisCreate, ObservationCreate
from app.models.plan import ExecutionPlan
from app.services.browser_research import BrowserResearch
from app.services.investigation_memory import investigation_memory
from app.services.passive_analysis import PassiveAnalysisEngine
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "passive"
FIXTURE_MANIFEST = json.loads(
    (FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8")
)


def _runtime_secrets() -> dict[str, str]:
    """Build synthetic pattern matches at runtime so repo files hold no tokens."""
    return {
        "{{GITHUB_PAT}}": "ghp_" + "0" * 36,
        "{{AWS_ACCESS_KEY}}": "AKIA" + "2" * 16,
        "{{GOOGLE_API_KEY}}": "AIza" + "A" * 35,
        "{{STRIPE_KEY}}": "sk_live_" + "a" * 24,
        "{{SLACK_TOKEN}}": "xoxb-" + "0" * 12 + "-" + "0" * 18,
        "{{PRIVATE_KEY_HEADER}}": "-----BEGIN " + "RSA PRIVATE KEY-----",
    }


def _raw_secrets() -> tuple[str, ...]:
    return (
        "ghp_" + "0" * 36,
        "AKIA" + "2" * 16,
        "AIza" + "A" * 35,
        "sk_live_" + "a" * 24,
        "xoxb-" + "0" * 12 + "-" + "0" * 18,
        "BEGIN " + "RSA PRIVATE KEY",
    )


@pytest.fixture
def allowed_scope(monkeypatch):
    monkeypatch.setenv(
        SCOPE_ENV_VAR,
        "app.example.test,www.app.example.test,cdn.app.example.test",
    )


@pytest.fixture
def session_id(allowed_scope):
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "passive-analysis-plan",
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


def _record_fixture(session_id: str, page: str) -> None:
    url = f"https://app.example.test/{page}"
    entry = FIXTURE_MANIFEST[url]
    html = (FIXTURE_DIR / entry["file"]).read_text(encoding="utf-8")
    for placeholder, value in _runtime_secrets().items():
        html = html.replace(placeholder, value)
    BrowserResearch().record_document(
        session_id,
        url=url,
        html=html,
        recorded_by="operator-1",
        headers=entry.get("headers", {}),
        request_origin=entry.get("request_origin"),
        tls=entry.get("tls"),
    )


def test_benign_page_creates_no_hypotheses(session_id):
    _record_fixture(session_id, "benign")
    result = PassiveAnalysisEngine().analyze(
        session_id, recorded_by="operator-1"
    )
    assert result.created == []
    assert result.skipped_duplicates == 0


def test_priority_1_headers_and_tls_create_verified_cited_hypotheses(session_id):
    _record_fixture(session_id, "missing")
    _record_fixture(session_id, "weak")
    _record_fixture(session_id, "tls")
    result = PassiveAnalysisEngine().analyze(
        session_id, recorded_by="operator-1"
    )
    rule_ids = {item.rule_id for item in result.created}
    assert {
        "headers.missing_csp",
        "headers.missing_hsts",
        "headers.missing_xfo",
        "headers.missing_xcto",
        "headers.missing_referrer_policy",
        "headers.missing_permissions_policy",
        "disclosure.version_header",
        "headers.weak_csp",
        "headers.weak_hsts",
        "tls.weak_protocol",
        "tls.expired_certificate",
    }.issubset(rule_ids)
    assert result.verified_count == len(result.created)
    for item in result.created:
        assert item.status == "verified"
        assert item.verdict == "passed"
        assert item.title.startswith("Possible ")
        assert item.citations
        detail = investigation_memory.get_hypothesis(item.hypothesis_id)
        assert detail is not None
        citations = [
            ev
            for ev in detail.evidence
            if isinstance(ev.content, dict)
            and ev.content.get("source") == "passive_analysis"
        ]
        assert citations
        assert all(ev.observation_id for ev in citations)
        assert all(ev.provenance == "observed" for ev in citations)
        assert all(ev.stance == "supports" for ev in citations)
        assert detail.verifications
        assert detail.verifications[-1].verdict == "passed"
        serialized = json.dumps(detail.model_dump(mode="json"))
        assert "confirmed vulnerability" not in serialized.lower()


def test_priority_2_cors_rules(session_id):
    _record_fixture(session_id, "cors")
    _record_fixture(session_id, "cors-reflect")
    result = PassiveAnalysisEngine().analyze(
        session_id, recorded_by="operator-1"
    )
    by_rule = {item.rule_id: item for item in result.created}
    assert "cors.wildcard_with_credentials" in by_rule
    assert "cors.wildcard_origin" not in by_rule
    assert "cors.reflected_origin" in by_rule
    cors_items = [item for item in result.created if item.rule_id.startswith("cors.")]
    assert len(cors_items) == 2
    for item in cors_items:
        assert item.verdict == "passed"
        assert item.citations[0].location == "header:access-control-allow-origin"


def test_priority_3_secrets_and_debug_rules_never_store_raw_values(session_id):
    _record_fixture(session_id, "secrets")
    result = PassiveAnalysisEngine().analyze(
        session_id, recorded_by="operator-1"
    )
    rule_ids = {item.rule_id for item in result.created}
    assert {
        "secrets.gitleaks:github-pat",
        "secrets.gitleaks:aws-access-token",
        "secrets.gitleaks:gcp-api-key",
        "secrets.gitleaks:stripe-access-token",
        "secrets.gitleaks:slack-access-token",
        "secrets.gitleaks:private-key",
        "debug:python-traceback",
        "debug:sql-error",
    }.issubset(rule_ids)
    assert all(item.verdict == "passed" for item in result.created)
    observations = investigation_memory.list_observations(
        session_id, limit=100, offset=0
    )
    details = [
        investigation_memory.get_hypothesis(item.hypothesis_id).model_dump(mode="json")
        for item in result.created
    ]
    serialized = json.dumps(
        {
            "observations": [obs.model_dump(mode="json") for obs in observations],
            "hypotheses": details,
        }
    )
    for raw in _raw_secrets():
        assert raw not in serialized
    assert "[REDACTED:" in serialized


def test_priority_4_dangling_cname_uses_stored_dns_observation(session_id):
    dangling = investigation_memory.add_observation(
        session_id,
        ObservationCreate(
            kind="dns_asset",
            target="app.example.test",
            summary="Passive DNS asset for app.example.test",
            data={
                "host": "app.example.test",
                "target": "app.example.test",
                "source_task_id": "task-1",
                "source": "asset_inventory",
                "collected_at": "2026-12-30T00:00:00Z",
                "cname_chain": ["portal.app.example.test", "old-site.github.io"],
                "resolution": {"status": "nxdomain", "addresses": []},
            },
        ),
        recorded_by="operator-1",
    )
    resolved = investigation_memory.add_observation(
        session_id,
        ObservationCreate(
            kind="dns_asset",
            target="cdn.app.example.test",
            summary="Passive DNS asset for cdn.app.example.test",
            data={
                "host": "cdn.app.example.test",
                "target": "app.example.test",
                "source_task_id": "task-1",
                "source": "asset_inventory",
                "collected_at": "2026-12-30T00:00:00Z",
                "cname_chain": ["cdn.cloudfront.net"],
                "resolution": {
                    "status": "resolved",
                    "addresses": ["203.0.113.10"],
                },
            },
        ),
        recorded_by="operator-1",
    )
    result = PassiveAnalysisEngine().analyze(
        session_id, recorded_by="operator-1"
    )
    assert [item.rule_id for item in result.created] == ["dns.dangling_cname"]
    item = result.created[0]
    assert item.verdict == "passed"
    assert item.citations[0].observation_id == dangling.observation_id
    assert item.citations[0].location == "dns:cname_chain"
    assert resolved.observation_id != dangling.observation_id
    detail = investigation_memory.get_hypothesis(item.hypothesis_id)
    assert "no request was sent to the cname target" in detail.rationale.lower()


def test_analysis_is_deduplicated(session_id):
    _record_fixture(session_id, "missing")
    engine = PassiveAnalysisEngine()
    first = engine.analyze(session_id, recorded_by="operator-1")
    assert first.created
    count_before = len(
        investigation_memory.list_hypotheses(session_id, limit=100, offset=0)
    )
    second = engine.analyze(session_id, recorded_by="operator-1")
    assert second.created == []
    assert second.skipped_duplicates == len(first.created)
    count_after = len(
        investigation_memory.list_hypotheses(session_id, limit=100, offset=0)
    )
    assert count_after == count_before


def test_verification_fails_when_cited_observation_changes(session_id):
    _record_fixture(session_id, "missing")
    engine = PassiveAnalysisEngine()
    created = engine.analyze(session_id, recorded_by="operator-1", verify=False)
    target = next(
        item for item in created.created if item.rule_id == "headers.missing_csp"
    )
    assert target.status == "discovered"
    observation_id = target.citations[0].observation_id
    observation = investigation_memory.get_observation(observation_id)
    data = dict(observation.data)
    headers = dict(data["response_headers"])
    headers["content-security-policy"] = "default-src 'self'"
    data["response_headers"] = headers
    with database.connect() as conn:
        conn.execute(
            "UPDATE investigation_observations SET data_json = ? "
            "WHERE observation_id = ?",
            (json.dumps(data), observation_id),
        )
    verification = engine.verify_hypothesis(
        target.hypothesis_id, recorded_by="operator-2"
    )
    assert verification.verdict == "failed"
    assert verification.status == "rejected"
    detail = investigation_memory.get_hypothesis(target.hypothesis_id)
    assert detail.status == "rejected"
    assert any(
        ev.stance == "contradicts"
        and isinstance(ev.content, dict)
        and ev.content.get("source") == "passive_verification"
        for ev in detail.evidence
    )
    assert detail.verifications[-1].verdict == "failed"


def test_verification_inconclusive_without_linked_observation(session_id):
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        HypothesisCreate(
            category="configuration",
            title="Possible missing CSP test case",
            description="Test hypothesis",
            rationale="Test rationale for missing citation",
            required_evidence="Check headers",
            confidence=10,
        ),
        created_by="operator-1",
        rule_id="headers.missing_csp",
        origin="passive-analysis",
        fingerprint="inconclusive-test-fingerprint",
    )
    investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        EvidenceCreate(
            kind="http_response",
            stance="supports",
            provenance="observed",
            summary="Citation without an observation id",
            content={
                "source": "passive_analysis",
                "rule_id": "headers.missing_csp",
                "location": "header:content-security-policy",
                "excerpt": "absent",
            },
        ),
        recorded_by="operator-1",
    )
    result = PassiveAnalysisEngine().verify_hypothesis(
        hypothesis.hypothesis_id, recorded_by="operator-2"
    )
    assert result.verdict == "inconclusive"
    assert result.status == "needs_evidence"


def test_verify_rejects_non_passive_hypothesis(session_id):
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        HypothesisCreate(
            category="configuration",
            title="Operator hypothesis",
            description="Manual",
            rationale="Manual rationale",
            required_evidence="Manual",
            confidence=5,
        ),
        created_by="operator-1",
    )
    with pytest.raises(ValueError):
        PassiveAnalysisEngine().verify_hypothesis(
            hypothesis.hypothesis_id, recorded_by="operator-2"
        )
