from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.active_testing.models import ActiveTestCreate
from app.active_testing.service import (
    ActiveTestAuthorizationError,
    ActiveTestEngine,
)
from app.agents.active_testing import (
    AGENT_CAPABILITIES,
    AGENT_ID,
    ORCHESTRATOR_PRINCIPAL,
    execute_active_testing,
    register_active_testing,
)
from app.agents.registry import Agent
from app.core.capabilities import required_capabilities_from_input
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import (
    EvidenceCreate,
    HypothesisCreate,
    ObservationCreate,
)
from app.models.plan import ExecutionPlan
from app.models.task import Task, TaskCreate
from app.services.investigation_memory import investigation_memory
from app.services.orchestration_scheduler import orchestration_scheduler
from app.services.orchestrator import AgentOrchestrator
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store
from app.services.plan_task_materializer import plan_task_materializer


def _setup(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    monkeypatch.setenv("NITO_DNS_PINNING_ENABLED", "false")
    monkeypatch.setenv("NITO_ACTIVE_TESTING_ENABLED", "true")
    plan_id = f"orchestrator-active-plan-{uuid4()}"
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
    return session_id, hypothesis.hypothesis_id


def _payload(session_id, hypothesis_id, **extra):
    payload = {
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
    payload.update(extra)
    return payload


def _task(payload):
    return Task(title="Propose active test", input={"parameters": payload})


def _agent():
    return Agent(
        id=AGENT_ID,
        name="NITO Active Testing",
        capabilities=AGENT_CAPABILITIES,
    )


@pytest.mark.anyio
async def test_registration_and_orchestrator_routing(monkeypatch):
    class FakeRegistry:
        def __init__(self):
            self.agent = None

        def get(self, agent_id):
            if self.agent is not None and self.agent.id == agent_id:
                return self.agent
            return None

        def register(self, agent):
            self.agent = agent
            return agent

        def update_capabilities(self, agent_id, capabilities):
            self.agent = self.agent.model_copy(
                update={"capabilities": list(capabilities)}
            )
            return self.agent

    class FakeExecutionEngine:
        def __init__(self):
            self.executors = {}

        def register_executor(self, agent_id, executor):
            self.executors[agent_id] = executor

    registry = FakeRegistry()
    engine = FakeExecutionEngine()
    register_active_testing(registry, engine)
    assert registry.agent.id == AGENT_ID
    assert set(registry.agent.capabilities) == set(AGENT_CAPABILITIES)
    assert engine.executors[AGENT_ID] is execute_active_testing
    assert required_capabilities_from_input({"action": "active_testing"}) == {
        "active_testing"
    }

    class FakeAgents:
        def list_all(self):
            return [registry.agent]

    class FakeExecutors:
        def get(self, agent_id):
            return engine.executors.get(agent_id)

    class FakeTasks:
        def __init__(self):
            self.created = []
            self.statuses = {}

        def list_all_tasks(self, status=None):
            return []

        def create_task(self, data):
            task = Task(**data.model_dump())
            self.created.append(task)
            self.statuses[task.id] = "pending"
            return task

        def update_status(self, task_id, status):
            self.statuses[task_id] = status
            return SimpleNamespace(id=task_id, status=status)

        def get_task(self, task_id):
            task = next(item for item in self.created if item.id == task_id)
            return task.model_copy(update={"status": self.statuses[task_id]})

    class FakeEngine:
        def __init__(self):
            self.enqueued = []

        async def enqueue_task(self, task_id):
            self.enqueued.append(task_id)

    fake_engine = FakeEngine()
    orchestrator = AgentOrchestrator(
        agent_registry=FakeAgents(),
        executors=FakeExecutors(),
        tasks=FakeTasks(),
        engine=fake_engine,
    )
    dispatched = await orchestrator.dispatch(
        TaskCreate(
            title="Propose an active test",
            input={"action": "active_testing", "parameters": {}},
        )
    )
    assert dispatched.agent_id == AGENT_ID
    assert dispatched.status == "queued"
    assert fake_engine.enqueued == [dispatched.id]


@pytest.mark.anyio
async def test_orchestrator_proposal_defaults_to_draft(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = ActiveTestEngine()
    result = await execute_active_testing(
        _agent(),
        _task(_payload(session_id, hypothesis_id)),
        engine=engine,
    )
    assert result["success"] is True
    assert result["output"]["status"] == "draft"
    assert result["output"]["approval_required"] is True
    assert result["output"]["execution_performed"] is False
    test = engine.get_test(result["output"]["test_id"])
    assert test.status == "draft"
    assert test.created_by == ORCHESTRATOR_PRINCIPAL
    assert engine.store.latest_approval(test.test_id) is None


@pytest.mark.anyio
async def test_orchestrator_submit_is_explicit_and_stops_at_pending(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = ActiveTestEngine()
    result = await execute_active_testing(
        _agent(),
        _task(
            _payload(
                session_id, hypothesis_id, submit_for_approval=True
            )
        ),
        engine=engine,
    )
    test = engine.get_test(result["output"]["test_id"])
    assert test.status == "pending_approval"
    assert test.approved_by is None
    assert test.approval_expires_at is None
    assert engine.store.latest_approval(test.test_id) is None
    assert result["output"]["execution_performed"] is False


@pytest.mark.anyio
@pytest.mark.parametrize(
    "override",
    [
        {"status": "approved"},
        {"status": "running"},
        {"auto_approve": True},
        {"auto_run": True},
        {"approved_by": "operator-1"},
        {"approved_at": "2027-01-01T00:00:00Z"},
        {"principal": "operator-1"},
        {"plan_digest": "tampered"},
    ],
)
async def test_orchestrator_input_cannot_set_state_or_approval(
    monkeypatch, override
):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = ActiveTestEngine()
    before = len(engine.list_tests(session_id=session_id))
    with pytest.raises(ValueError):
        await execute_active_testing(
            _agent(),
            _task(_payload(session_id, hypothesis_id, **override)),
            engine=engine,
        )
    assert len(engine.list_tests(session_id=session_id)) == before


def test_orchestrator_cannot_bypass_active_test_approval(monkeypatch):
    session_id, hypothesis_id = _setup(monkeypatch)
    engine = ActiveTestEngine()
    test = engine.propose_from_orchestrator(
        ActiveTestCreate.model_validate(_payload(session_id, hypothesis_id)),
        ORCHESTRATOR_PRINCIPAL,
    )
    assert test.status == "draft"

    with pytest.raises(ActiveTestAuthorizationError):
        engine.approve_test(test.test_id, ORCHESTRATOR_PRINCIPAL)
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(test.test_id, ORCHESTRATOR_PRINCIPAL)

    submitted = engine.submit_for_approval(test.test_id, ORCHESTRATOR_PRINCIPAL)
    assert submitted.status == "pending_approval"
    with pytest.raises(ActiveTestAuthorizationError):
        engine.run_test(test.test_id, ORCHESTRATOR_PRINCIPAL)

    current = engine.get_test(test.test_id)
    assert current.status == "pending_approval"
    assert current.approved_by is None
    assert engine.store.latest_approval(test.test_id) is None

    deny_audit = [
        item
        for item in engine.list_audit(test.test_id)
        if item.decision == "deny"
        and item.principal == ORCHESTRATOR_PRINCIPAL
    ]
    assert deny_audit


def test_plan_gate_still_guards_active_testing_steps(monkeypatch):
    monkeypatch.setenv(SCOPE_ENV_VAR, "app.example.test")
    monkeypatch.setenv("NITO_DNS_PINNING_ENABLED", "false")
    monkeypatch.setenv("NITO_ACTIVE_TESTING_ENABLED", "true")
    plan_id = f"orchestrator-plan-gate-{uuid4()}"
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": plan_id,
            "goal": "Propose an active test for review",
            "authorized_scope": "app.example.test only",
            "authorization_confirmed": True,
            "steps": [
                {
                    "id": "propose",
                    "title": "Propose active test",
                    "action": "active_testing",
                    "input": {"session_id": "s", "hypothesis_id": "h"},
                }
            ],
        }
    )
    plan_store.create(plan)
    with pytest.raises(PermissionError):
        plan_session_store.create(plan.plan_id)

    plan_store.approve(
        plan.plan_id,
        approved_by="operator-1",
        approval_note="Reviewed plan and authorized scope",
    )
    session = plan_session_store.create(plan.plan_id)
    run = orchestration_scheduler.create_run(session.session_id)
    tasks = plan_task_materializer.materialize(run.run_id)
    assert len(tasks) == 1
    assert tasks[0].status == "pending"
    assert tasks[0].input["action"] == "active_testing"
