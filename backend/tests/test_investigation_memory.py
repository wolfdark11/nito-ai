import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.api.investigations import (
    add_hypothesis_evidence,
    add_investigation_observation,
    create_investigation_hypothesis,
    get_investigation_hypothesis,
    list_investigation_hypotheses,
    list_investigation_observations,
    update_investigation_hypothesis_status,
)
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import (
    EvidenceCreate,
    HypothesisCreate,
    HypothesisStatusUpdate,
    ObservationCreate,
)
from app.models.plan import ExecutionPlan
from app.services.investigation_memory import (
    InvestigationMemory,
    ScopeViolationError,
    investigation_memory,
)
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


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
def allowed_scope(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test,api.example.test")


@pytest.fixture
def session_id(allowed_scope):
    return _make_approved_session("investigation-plan")


def _observation(**overrides):
    values = {
        "kind": "page",
        "target": "app.example.test",
        "summary": "Support form page observed at /support",
        "data": {"path": "/support"},
    }
    values.update(overrides)
    return ObservationCreate.model_validate(values)


def _hypothesis(**overrides):
    values = {
        "category": "authorization",
        "title": "Support uploads may lack access control",
        "rationale": (
            "The support form accepts receipt uploads without a visible "
            "ownership check."
        ),
        "confidence": 30,
    }
    values.update(overrides)
    return HypothesisCreate.model_validate(values)


def _evidence(**overrides):
    values = {
        "kind": "http_response",
        "stance": "supports",
        "provenance": "observed",
        "summary": "Response disclosed another user's receipt identifier",
    }
    values.update(overrides)
    return EvidenceCreate.model_validate(values)


def test_observation_is_persisted_and_survives_store_restart(session_id):
    created = investigation_memory.add_observation(
        session_id,
        _observation(),
        recorded_by="operator-1",
    )

    listed = InvestigationMemory().list_observations(session_id)

    assert listed == [created]
    assert created.recorded_by == "operator-1"
    assert created.data == {"path": "/support"}


def test_observation_outside_configured_scope_is_rejected(session_id):
    with pytest.raises(ScopeViolationError):
        investigation_memory.add_observation(
            session_id,
            _observation(target="outside.example.test"),
            recorded_by="operator-1",
        )

    assert investigation_memory.list_observations(session_id) == []


def test_observation_is_rejected_when_scope_is_not_configured(session_id, monkeypatch):
    monkeypatch.delenv(SCOPE_ENV_VAR)

    with pytest.raises(ScopeViolationError, match="not configured"):
        investigation_memory.add_observation(
            session_id,
            _observation(),
            recorded_by="operator-1",
        )


def test_observation_target_is_normalized_and_invalid_targets_fail_validation():
    assert _observation(target="  APP.Example.Test. ").target == "app.example.test"

    for target in (
        "https://app.example.test/support",
        "127.0.0.1",
        "*.example.test",
        "localhost",
    ):
        with pytest.raises(ValidationError):
            _observation(target=target)


def test_observation_rejects_unbounded_or_non_json_data():
    with pytest.raises(ValidationError):
        _observation(data={"blob": "a" * 9000})

    with pytest.raises(ValidationError):
        _observation(data={"blob": object()})


def test_secrets_are_redacted_in_observation_text_and_data(session_id):
    created = investigation_memory.add_observation(
        session_id,
        _observation(
            summary="Observed api_key=super-secret-value on the support page",
            data={
                "password": "hunter2-secret",
                "header": "Bearer abc.def.ghi",
            },
        ),
        recorded_by="operator-1",
    )

    assert "super-secret-value" not in created.summary
    assert "hunter2-secret" not in str(created.data)
    assert "abc.def.ghi" not in str(created.data)
    assert "[REDACTED]" in created.summary


def test_hypothesis_starts_discovered_and_requires_rationale(session_id):
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        _hypothesis(),
        created_by="operator-1",
    )

    assert hypothesis.status == "discovered"
    assert hypothesis.created_by == "operator-1"
    assert hypothesis.updated_by == "operator-1"

    with pytest.raises(ValidationError):
        HypothesisCreate.model_validate(
            {
                "category": "business_logic",
                "title": "Receipt flow state mismatch",
            }
        )


def test_verified_status_requires_observed_supporting_evidence(session_id):
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        _hypothesis(),
        created_by="operator-1",
    )

    with pytest.raises(ValueError, match="Cannot move"):
        investigation_memory.update_status(
            hypothesis.hypothesis_id,
            "verified",
            updated_by="operator-2",
        )

    under_review = investigation_memory.update_status(
        hypothesis.hypothesis_id,
        "under_review",
        updated_by="operator-2",
    )
    assert under_review.status == "under_review"
    assert under_review.updated_by == "operator-2"

    supplied = investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        _evidence(
            provenance="operator_supplied",
            summary="Operator reported a possible access-control gap",
        ),
        recorded_by="operator-1",
    )
    with pytest.raises(ValueError, match="observed provenance"):
        investigation_memory.update_status(
            hypothesis.hypothesis_id,
            "verified",
            updated_by="operator-2",
        )

    observed = investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        _evidence(),
        recorded_by="operator-2",
    )
    verified = investigation_memory.update_status(
        hypothesis.hypothesis_id,
        "verified",
        updated_by="operator-2",
    )

    assert verified.status == "verified"
    assert [item.evidence_id for item in verified.evidence] == [
        supplied.evidence_id,
        observed.evidence_id,
    ]


def test_contradicting_evidence_and_rejected_is_terminal(session_id):
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        _hypothesis(),
        created_by="operator-1",
    )
    investigation_memory.update_status(
        hypothesis.hypothesis_id,
        "under_review",
        updated_by="operator-1",
    )
    investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        _evidence(
            stance="contradicts",
            summary="Response denied access to the other receipt identifier",
        ),
        recorded_by="operator-1",
    )

    rejected = investigation_memory.update_status(
        hypothesis.hypothesis_id,
        "rejected",
        updated_by="operator-1",
    )

    assert rejected.status == "rejected"
    with pytest.raises(ValueError, match="Cannot move"):
        investigation_memory.update_status(
            hypothesis.hypothesis_id,
            "under_review",
            updated_by="operator-1",
        )


def test_evidence_observation_link_must_belong_to_the_same_session(session_id):
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        _hypothesis(),
        created_by="operator-1",
    )
    other_session = _make_approved_session("other-investigation-plan")
    other_observation = investigation_memory.add_observation(
        other_session,
        _observation(),
        recorded_by="operator-1",
    )

    with pytest.raises(ValueError, match="different session"):
        investigation_memory.add_evidence(
            hypothesis.hypothesis_id,
            _evidence(observation_id=other_observation.observation_id),
            recorded_by="operator-1",
        )

    with pytest.raises(ValueError, match="not found"):
        investigation_memory.add_evidence(
            hypothesis.hypothesis_id,
            _evidence(observation_id="missing-observation"),
            recorded_by="operator-1",
        )


def test_listing_is_bounded_and_unknown_session_returns_none(session_id):
    for index in range(3):
        investigation_memory.create_hypothesis(
            session_id,
            _hypothesis(title=f"Hypothesis number {index + 1}"),
            created_by="operator-1",
        )

    listed = investigation_memory.list_hypotheses(session_id, limit=2)
    assert len(listed) == 2

    with pytest.raises(ValueError):
        investigation_memory.list_hypotheses(session_id, limit=0)
    with pytest.raises(ValueError):
        investigation_memory.list_hypotheses(session_id, offset=10001)

    assert investigation_memory.list_hypotheses("unknown-session") is None
    assert investigation_memory.list_observations("unknown-session") is None
    with pytest.raises(LookupError):
        investigation_memory.create_hypothesis(
            "unknown-session",
            _hypothesis(),
            created_by="operator-1",
        )


def test_hypothesis_detail_and_evidence_survive_reload(session_id):
    observation = investigation_memory.add_observation(
        session_id,
        _observation(),
        recorded_by="operator-1",
    )
    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        _hypothesis(),
        created_by="operator-1",
    )
    evidence = investigation_memory.add_evidence(
        hypothesis.hypothesis_id,
        _evidence(
            observation_id=observation.observation_id,
            content={"status_code": 200, "body_excerpt": "receipt_id=42"},
        ),
        recorded_by="operator-2",
    )

    detail = InvestigationMemory().get_hypothesis(hypothesis.hypothesis_id)

    assert detail.status == "discovered"
    assert detail.evidence == [evidence]
    assert detail.evidence[0].content == {
        "status_code": 200,
        "body_excerpt": "receipt_id=42",
    }


def test_api_records_observation_and_rejects_out_of_scope_target(session_id):
    observation = add_investigation_observation(
        session_id,
        _observation(),
        principal="operator-1",
    )

    assert observation.session_id == session_id
    assert observation.recorded_by == "operator-1"

    with pytest.raises(HTTPException) as exc:
        add_investigation_observation(
            session_id,
            _observation(target="outside.example.test"),
            principal="operator-1",
        )

    assert exc.value.status_code == 403


def test_api_unknown_session_returns_404():
    with pytest.raises(HTTPException) as exc:
        list_investigation_observations(
            "missing-session",
            limit=20,
            offset=0,
            principal="operator-1",
        )
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        create_investigation_hypothesis(
            "missing-session",
            _hypothesis(),
            principal="operator-1",
        )
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        list_investigation_hypotheses(
            "missing-session",
            limit=20,
            offset=0,
            principal="operator-1",
        )
    assert exc.value.status_code == 404


def test_api_evidence_gate_returns_409_without_confirming(session_id):
    hypothesis = create_investigation_hypothesis(
        session_id,
        _hypothesis(),
        principal="operator-1",
    )
    updated = update_investigation_hypothesis_status(
        hypothesis.hypothesis_id,
        HypothesisStatusUpdate(status="under_review"),
        principal="operator-2",
    )
    assert updated.status == "under_review"

    with pytest.raises(HTTPException) as exc:
        update_investigation_hypothesis_status(
            hypothesis.hypothesis_id,
            HypothesisStatusUpdate(status="verified"),
            principal="operator-2",
        )

    assert exc.value.status_code == 409
    assert "observed provenance" in exc.value.detail

    evidence = add_hypothesis_evidence(
        hypothesis.hypothesis_id,
        _evidence(),
        principal="operator-2",
    )
    verified = update_investigation_hypothesis_status(
        hypothesis.hypothesis_id,
        HypothesisStatusUpdate(status="verified"),
        principal="operator-2",
    )

    assert verified.status == "verified"
    assert [item.evidence_id for item in verified.evidence] == [
        evidence.evidence_id
    ]
    assert (
        get_investigation_hypothesis(
            hypothesis.hypothesis_id,
            principal="operator-1",
        )
        == verified
    )


def test_api_unknown_hypothesis_returns_404():
    with pytest.raises(HTTPException) as exc:
        get_investigation_hypothesis("missing-hypothesis", principal="operator-1")
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        add_hypothesis_evidence(
            "missing-hypothesis",
            _evidence(),
            principal="operator-1",
        )
    assert exc.value.status_code == 404
