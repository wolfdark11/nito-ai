from datetime import datetime, timezone
from uuid import uuid4

import pytest

from app.active_testing.advisory import draft_rationale, interpret_results
from app.active_testing.models import (
    ActiveTestAdvisoryRequest,
    ActiveTestCreate,
)
from app.active_testing.service import ActiveTestEngine
from app.ai.providers import ProviderError
from app.ai.schemas import AIResponse
from app.api import active_testing as active_testing_api
from app.core.approval_auth import require_approval_principal
from app.core.database import database
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import (
    EvidenceCreate,
    HypothesisCreate,
    ObservationCreate,
)
from app.models.plan import ExecutionPlan
from app.services.investigation_memory import investigation_memory
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store


class FakeGateway:
    def __init__(self, content="Advisory text for human review.", error=None):
        self.content = content
        self.error = error
        self.requests = []

    async def generate(self, request):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return AIResponse(
            provider="fake-provider",
            model="fake-model",
            content=self.content,
        )


def _setup(monkeypatch, enable_ai=True):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    monkeypatch.setenv("NITO_DNS_PINNING_ENABLED", "false")
    monkeypatch.setenv("NITO_ACTIVE_TESTING_ENABLED", "true")
    if enable_ai:
        monkeypatch.setenv("NITO_ACTIVE_TESTING_AI_ENABLED", "true")
    else:
        monkeypatch.delenv("NITO_ACTIVE_TESTING_AI_ENABLED", raising=False)
    plan_id = f"active-advisory-plan-{uuid4()}"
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
            data={
                "url": "https://app.example.test/",
                "response_headers": {"server": "test"},
            },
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
    engine = ActiveTestEngine()
    test = engine.create_test(
        session_id,
        ActiveTestCreate.model_validate(
            {
                "session_id": session_id,
                "hypothesis_id": hypothesis.hypothesis_id,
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
        ),
        "operator-1",
    )
    return engine, test, hypothesis.hypothesis_id


def _snapshot(engine, test_id, hypothesis_id):
    test = engine.get_test(test_id)
    hypothesis = investigation_memory.get_hypothesis(hypothesis_id)
    with database.connect() as conn:
        approvals = conn.execute(
            "SELECT COUNT(*) AS count FROM active_test_approvals WHERE test_id = ?",
            (test_id,),
        ).fetchone()["count"]
        verifications = conn.execute(
            "SELECT COUNT(*) AS count FROM investigation_hypothesis_verifications "
            "WHERE hypothesis_id = ?",
            (hypothesis_id,),
        ).fetchone()["count"]
    return {
        "test": test.model_dump(mode="json"),
        "hypothesis": hypothesis.model_dump(mode="json"),
        "approvals": approvals,
        "verifications": verifications,
    }


@pytest.mark.anyio
async def test_rationale_is_advisory_only_and_never_mutates_state(monkeypatch):
    engine, test, hypothesis_id = _setup(monkeypatch)
    before = _snapshot(engine, test.test_id, hypothesis_id)
    gateway = FakeGateway("Bounded header check; reviewer should confirm scope.")

    result = await draft_rationale(test, provider_gateway=gateway)

    assert result.status == "generated"
    assert result.advisory_only is True
    assert result.state_changed is False
    assert result.redaction_applied is True
    assert result.provider == "fake-provider"
    assert result.model == "fake-model"
    assert "Bounded header check" in result.advisory_text
    assert len(gateway.requests) == 1
    assert gateway.requests[0].task_type == "active_testing"
    assert gateway.requests[0].allow_cloud is False
    assert _snapshot(engine, test.test_id, hypothesis_id) == before


@pytest.mark.anyio
async def test_interpret_redacts_captured_data_before_gateway_call(monkeypatch):
    engine, test, hypothesis_id = _setup(monkeypatch)
    raw_secrets = [
        "Bearer eyJhbGciOiJIUzI1NiJ9.secret-token-value",
        "password=super-secret-password",
        "sk-abcdefghijklmnopqrstuvwx1234",
        "raw-cookie-secret-value",
    ]
    run_id = f"run-{uuid4()}"
    engine.store.create_run(
        run_id=run_id,
        test_id=test.test_id,
        session_id=test.session_id,
        hypothesis_id=test.hypothesis_id,
        status="completed",
        started_at=datetime.now(timezone.utc),
        created_by="operator-1",
    )
    engine.store.add_request(
        request_id=f"req-{uuid4()}",
        run_id=run_id,
        test_id=test.test_id,
        target_url="https://app.example.test/",
        method="GET",
        category="security_headers",
        status_code=200,
        response_headers={
            "authorization": raw_secrets[0],
            "set-cookie": f"session={raw_secrets[3]}; HttpOnly",
            "x-api-key": "api-key-value-should-be-redacted",
            "server": "test",
        },
        response_sha256=None,
        response_bytes=120,
        response_excerpt=(
            f"debug output: {raw_secrets[1]} and api_key={raw_secrets[2]}"
        ),
        outcome="completed",
        created_at=datetime.now(timezone.utc),
    )
    records = engine.store.list_requests(test.test_id)
    before = _snapshot(engine, test.test_id, hypothesis_id)
    gateway = FakeGateway(f"Reviewer note with echoed {raw_secrets[2]}")

    result = await interpret_results(test, records, provider_gateway=gateway)

    assert result.status == "generated"
    assert result.advisory_only is True
    assert result.state_changed is False
    assert len(gateway.requests) == 1
    request = gateway.requests[0]
    assert request.task_type == "active_testing"
    prompt = "\n".join(message.content for message in request.messages)
    for secret in raw_secrets:
        assert secret not in prompt
    assert "api-key-value-should-be-redacted" not in prompt
    assert "[REDACTED]" in prompt
    assert "raw-cookie-secret-value" not in result.advisory_text
    assert "[REDACTED]" in result.advisory_text
    assert _snapshot(engine, test.test_id, hypothesis_id) == before


@pytest.mark.anyio
async def test_interpret_without_results_skips_gateway(monkeypatch):
    engine, test, hypothesis_id = _setup(monkeypatch)
    before = _snapshot(engine, test.test_id, hypothesis_id)
    gateway = FakeGateway()

    result = await interpret_results(test, [], provider_gateway=gateway)

    assert result.status == "skipped_no_results"
    assert gateway.requests == []
    assert _snapshot(engine, test.test_id, hypothesis_id) == before


@pytest.mark.anyio
async def test_ai_advisory_disabled_by_server_makes_no_call(monkeypatch):
    engine, test, hypothesis_id = _setup(monkeypatch, enable_ai=False)
    before = _snapshot(engine, test.test_id, hypothesis_id)
    gateway = FakeGateway()

    rationale = await draft_rationale(test, provider_gateway=gateway)
    interpretation = await interpret_results(
        test, [], provider_gateway=gateway
    )

    assert rationale.status == "disabled_by_server"
    assert interpretation.status == "disabled_by_server"
    assert gateway.requests == []
    assert _snapshot(engine, test.test_id, hypothesis_id) == before


@pytest.mark.anyio
async def test_gateway_unavailable_returns_status_without_state_change(monkeypatch):
    engine, test, hypothesis_id = _setup(monkeypatch)
    before = _snapshot(engine, test.test_id, hypothesis_id)
    gateway = FakeGateway(error=ProviderError("provider unavailable"))

    result = await draft_rationale(test, provider_gateway=gateway)

    assert result.status == "unavailable"
    assert result.state_changed is False
    assert _snapshot(engine, test.test_id, hypothesis_id) == before


@pytest.mark.anyio
async def test_cloud_consent_is_forwarded_to_gateway(monkeypatch):
    engine, test, _ = _setup(monkeypatch)
    gateway = FakeGateway()

    await draft_rationale(test, allow_cloud=True, provider_gateway=gateway)

    assert gateway.requests[0].allow_cloud is True


@pytest.mark.anyio
async def test_api_advisory_route_audits_without_state_change(monkeypatch):
    engine, test, hypothesis_id = _setup(monkeypatch)
    before = _snapshot(engine, test.test_id, hypothesis_id)

    class StubAdvisory:
        advisory_type = "rationale"
        status = "generated"
        provider = "fake-provider"
        model = "fake-model"

    async def fake_draft(test_arg, *, allow_cloud=False):
        assert test_arg.test_id == test.test_id
        assert allow_cloud is True
        return StubAdvisory()

    monkeypatch.setattr(active_testing_api, "draft_rationale", fake_draft)
    monkeypatch.setattr(
        active_testing_api, "active_testing_engine", engine
    )
    response = await active_testing_api.active_test_ai_rationale(
        test.test_id,
        ActiveTestAdvisoryRequest(allow_cloud=True),
        principal="operator-1",
    )
    assert response.advisory_type == "rationale"
    audit = engine.list_audit(test.test_id)
    assert any(
        item.action == "ai_advisory_requested"
        and item.detail.get("state_changed") is False
        for item in audit
    )
    assert _snapshot(engine, test.test_id, hypothesis_id) == before


def test_new_advisory_routes_require_operator_auth():
    paths = {route.path for route in active_testing_api.router.routes}
    assert "/active-tests/{test_id}/ai/rationale" in paths
    assert "/active-tests/{test_id}/ai/interpret" in paths
    for route in active_testing_api.router.routes:
        dependencies = [dep.call for dep in route.dependant.dependencies]
        assert require_approval_principal in dependencies
