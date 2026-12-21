from types import SimpleNamespace

import pytest

from app.agents.registry import Agent
from app.agents.web_security_headers import (
    AGENT_ID as WEB_SECURITY_HEADERS_AGENT_ID,
    execute_web_security_headers,
    register_web_security_headers,
)
from app.agents.asset_inventory import (
    AGENT_ID as ASSET_INVENTORY_AGENT_ID,
    execute_asset_inventory,
    register_asset_inventory,
)
from app.models.task import Task, TaskCreate
from app.services.orchestrator import AgentOrchestrator, OrchestrationError


class FakeAgents:
    def __init__(self, agents):
        self.agents = agents

    def list_all(self):
        return self.agents


class FakeExecutors:
    def __init__(self, agent_ids):
        self.agent_ids = set(agent_ids)

    def get(self, agent_id):
        return object() if agent_id in self.agent_ids else None


class FakeTasks:
    def __init__(self, queued=None):
        self.queued = queued or []
        self.created = []
        self.statuses = {}

    def list_tasks(self, status=None):
        return self.queued if status == "queued" else []

    def list_all_tasks(self, status=None):
        return self.queued if status == "queued" else []

    def create_task(self, data):
        task = Task(**data.model_dump())
        self.created.append(task)
        self.statuses[task.id] = "pending"
        return task

    def assign_agent(self, task_id, agent_id):
        index = next(i for i, item in enumerate(self.created) if item.id == task_id)
        self.created[index] = self.created[index].model_copy(update={"agent_id": agent_id})
        return self.created[index]

    def update_status(self, task_id, status):
        self.statuses[task_id] = status
        return SimpleNamespace(id=task_id, status=status)

    def get_task(self, task_id):
        task = next(item for item in self.created if item.id == task_id)
        return task.model_copy(update={"status": self.statuses[task_id]})

    def delete_task(self, task_id):
        self.statuses.pop(task_id, None)
        return True


class FakeEngine:
    def __init__(self, error=None):
        self.error = error
        self.enqueued = []

    async def enqueue_task(self, task_id):
        if self.error:
            raise self.error
        self.enqueued.append(task_id)


def make_orchestrator(agents, executor_ids, tasks=None, engine=None):
    return AgentOrchestrator(
        agent_registry=FakeAgents(agents),
        executors=FakeExecutors(executor_ids),
        tasks=tasks or FakeTasks(),
        engine=engine or FakeEngine(),
    )


@pytest.mark.anyio
async def test_dispatch_selects_first_eligible_idle_agent():
    first = Agent(id="agent-disabled", name="Disabled", status="disabled")
    second = Agent(id="agent-ready", name="Ready")
    tasks = FakeTasks()
    engine = FakeEngine()
    service = make_orchestrator([first, second], ["agent-ready"], tasks, engine)

    result = await service.dispatch(
        TaskCreate(title="Orchestrator dispatch test", input={"mode": "test"})
    )

    assert result.agent_id == "agent-ready"
    assert result.status == "queued"
    assert engine.enqueued == [result.id]


@pytest.mark.anyio
async def test_dispatch_respects_explicit_agent_id():
    ready = Agent(id="agent-ready", name="Ready")
    other = Agent(id="agent-other", name="Other")
    engine = FakeEngine()
    service = make_orchestrator([ready, other], ["agent-ready", "agent-other"], engine=engine)

    result = await service.dispatch(
        TaskCreate(
            title="Explicit agent dispatch",
            agent_id="agent-other",
        )
    )

    assert result.agent_id == "agent-other"
    assert engine.enqueued == [result.id]


@pytest.mark.anyio
async def test_dispatch_rejects_agent_without_executor():
    ready = Agent(id="agent-ready", name="Ready")
    service = make_orchestrator([ready], [])

    with pytest.raises(OrchestrationError, match="No eligible idle agent"):
        await service.dispatch(TaskCreate(title="Missing executor test"))

    assert service.tasks.created == []


@pytest.mark.anyio
async def test_dispatch_does_not_reuse_agent_with_queued_task():
    ready = Agent(id="agent-ready", name="Ready")
    queued = SimpleNamespace(agent_id="agent-ready")
    service = make_orchestrator(
        [ready],
        ["agent-ready"],
        tasks=FakeTasks(queued=[queued]),
    )

    with pytest.raises(OrchestrationError, match="No eligible idle agent"):
        await service.dispatch(TaskCreate(title="Reserved agent test"))


@pytest.mark.anyio
async def test_dispatch_rolls_back_task_when_engine_rejects_enqueue():
    ready = Agent(id="agent-ready", name="Ready")
    tasks = FakeTasks()
    engine = FakeEngine(error=RuntimeError("engine is stopping"))
    service = make_orchestrator([ready], ["agent-ready"], tasks, engine)

    with pytest.raises(RuntimeError, match="engine is stopping"):
        await service.dispatch(TaskCreate(title="Rollback dispatch test"))

    assert len(tasks.created) == 1
    assert tasks.statuses[tasks.created[0].id] == "cancelled"
    assert engine.enqueued == []


@pytest.mark.anyio
async def test_dispatch_routes_to_agent_with_required_capabilities():
    basic = Agent(id="agent-basic", name="Basic", capabilities=["inventory"])
    security = Agent(
        id="agent-security",
        name="Security",
        capabilities=["network_scan", "web_audit"],
    )
    service = make_orchestrator(
        [basic, security],
        ["agent-basic", "agent-security"],
    )

    result = await service.dispatch(
        TaskCreate(
            title="Capability routing test",
            input={"required_capabilities": ["WEB_AUDIT", "network_scan"]},
        )
    )

    assert result.agent_id == "agent-security"


@pytest.mark.anyio
async def test_dispatch_rejects_explicit_agent_missing_capability():
    agent = Agent(id="agent-basic", name="Basic", capabilities=["inventory"])
    service = make_orchestrator([agent], ["agent-basic"])

    with pytest.raises(OrchestrationError, match="does not support"):
        await service.dispatch(
            TaskCreate(
                title="Unsupported capability test",
                agent_id="agent-basic",
                input={"required_capabilities": ["web_audit"]},
            )
        )

    assert service.tasks.created == []


@pytest.mark.anyio
async def test_dispatch_rejects_malformed_required_capabilities():
    agent = Agent(id="agent-ready", name="Ready", capabilities=["web_audit"])
    service = make_orchestrator([agent], ["agent-ready"])

    with pytest.raises(OrchestrationError, match="list of non-empty strings"):
        await service.dispatch(
            TaskCreate(
                title="Malformed capabilities test",
                input={"required_capabilities": "web_audit"},
            )
        )

    assert service.tasks.created == []


@pytest.mark.anyio
async def test_dispatch_rejects_too_many_required_capabilities():
    agent = Agent(id="agent-ready", name="Ready")
    service = make_orchestrator([agent], ["agent-ready"])

    with pytest.raises(OrchestrationError, match="cannot exceed"):
        await service.dispatch(
            TaskCreate(
                title="Too many required capabilities",
                input={
                    "required_capabilities": [
                        f"capability-{index}" for index in range(33)
                    ]
                },
            )
        )

    assert service.tasks.created == []


@pytest.mark.anyio
async def test_dispatch_rejects_overlong_required_capability_name():
    agent = Agent(id="agent-ready", name="Ready")
    service = make_orchestrator([agent], ["agent-ready"])

    with pytest.raises(OrchestrationError, match="cannot exceed"):
        await service.dispatch(
            TaskCreate(
                title="Overlong required capability",
                input={"required_capabilities": ["x" * 65]},
            )
        )

    assert service.tasks.created == []


@pytest.mark.anyio
async def test_dispatch_existing_task_assigns_and_queues_pending_task():
    ready = Agent(
        id="agent-ready-existing",
        name="Ready Existing",
        capabilities=["network_audit", "asset_inventory"],
    )
    tasks = FakeTasks()
    existing = Task(
        id="existing-task-01",
        title="Existing plan task",
        input={"action": "asset_inventory", "required_capabilities": ["network_audit"]},
    )
    tasks.created.append(existing)
    tasks.statuses[existing.id] = "pending"
    engine = FakeEngine()
    service = make_orchestrator([ready], [ready.id], tasks, engine)

    result = await service.dispatch_existing_task(existing.id)

    assert result.agent_id == ready.id
    assert result.status == "queued"
    assert engine.enqueued == [existing.id]


@pytest.mark.anyio
async def test_dispatch_existing_task_is_idempotent_for_queued_task():
    ready = Agent(id="agent-ready-existing", name="Ready Existing")
    tasks = FakeTasks()
    existing = Task(id="existing-task-02", title="Existing plan task")
    tasks.created.append(existing)
    tasks.statuses[existing.id] = "queued"
    engine = FakeEngine()
    service = make_orchestrator([ready], [ready.id], tasks, engine)

    result = await service.dispatch_existing_task(existing.id)

    assert result.status == "queued"
    assert engine.enqueued == []


@pytest.mark.anyio
async def test_dispatch_existing_task_is_idempotent_for_running_task():
    ready = Agent(id="agent-ready-existing", name="Ready Existing")
    tasks = FakeTasks()
    existing = Task(id="existing-task-03", title="Existing plan task")
    tasks.created.append(existing)
    tasks.statuses[existing.id] = "running"
    engine = FakeEngine()
    service = make_orchestrator([ready], [ready.id], tasks, engine)

    result = await service.dispatch_existing_task(existing.id)

    assert result.status == "running"
    assert engine.enqueued == []


@pytest.mark.anyio
async def test_dispatch_existing_task_accepts_concurrent_dispatch_winner():
    ready = Agent(id="agent-ready-existing", name="Ready Existing")

    class RacingTasks(FakeTasks):
        def assign_agent(self, task_id, agent_id):
            super().assign_agent(task_id, agent_id)
            self.statuses[task_id] = "queued"
            raise ValueError("Task was queued by another process")

    tasks = RacingTasks()
    existing = Task(id="existing-task-04", title="Existing plan task")
    tasks.created.append(existing)
    tasks.statuses[existing.id] = "pending"
    engine = FakeEngine()
    service = make_orchestrator([ready], [ready.id], tasks, engine)

    result = await service.dispatch_existing_task(existing.id)

    assert result.status == "queued"
    assert engine.enqueued == []



@pytest.mark.anyio
async def test_orchestrator_dispatches_to_registered_asset_inventory_agent():
    class FakeRegistry:
        def __init__(self):
            self.agent = None

        def get(self, agent_id):
            assert agent_id == ASSET_INVENTORY_AGENT_ID
            return self.agent

        def register(self, agent):
            self.agent = agent

    class FakeRegistrationEngine:
        def __init__(self):
            self.executors = {}

        def register_executor(self, agent_id, executor):
            self.executors[agent_id] = executor

    registration_registry = FakeRegistry()
    registration_engine = FakeRegistrationEngine()
    register_asset_inventory(registration_registry, registration_engine)

    tasks = FakeTasks()
    dispatch_engine = FakeEngine()
    service = AgentOrchestrator(
        agent_registry=FakeAgents([registration_registry.agent]),
        executors=FakeExecutors(registration_engine.executors),
        tasks=tasks,
        engine=dispatch_engine,
    )

    result = await service.dispatch(
        TaskCreate(
            title="Asset inventory orchestration",
            input={
                "target": "example.com",
                "required_capabilities": ["asset_inventory"],
            },
        )
    )

    assert result.agent_id == ASSET_INVENTORY_AGENT_ID
    assert result.status == "queued"
    assert dispatch_engine.enqueued == [result.id]
    assert registration_engine.executors[ASSET_INVENTORY_AGENT_ID] is execute_asset_inventory



@pytest.mark.anyio
async def test_orchestrator_dispatches_to_registered_web_security_headers_agent():
    class FakeRegistry:
        def __init__(self):
            self.agent = None

        def get(self, agent_id):
            assert agent_id == WEB_SECURITY_HEADERS_AGENT_ID
            return self.agent

        def register(self, agent):
            self.agent = agent

    class FakeRegistrationEngine:
        def __init__(self):
            self.executors = {}

        def register_executor(self, agent_id, executor):
            self.executors[agent_id] = executor

    registration_registry = FakeRegistry()
    registration_engine = FakeRegistrationEngine()
    register_web_security_headers(registration_registry, registration_engine)

    tasks = FakeTasks()
    dispatch_engine = FakeEngine()
    service = AgentOrchestrator(
        agent_registry=FakeAgents([registration_registry.agent]),
        executors=FakeExecutors(registration_engine.executors),
        tasks=tasks,
        engine=dispatch_engine,
    )

    result = await service.dispatch(
        TaskCreate(
            title="HTTPS security headers orchestration",
            input={
                "target": "example.com",
                "required_capabilities": ["web_security_headers"],
            },
        )
    )

    assert result.agent_id == WEB_SECURITY_HEADERS_AGENT_ID
    assert result.status == "queued"
    assert dispatch_engine.enqueued == [result.id]
    assert registration_engine.executors[WEB_SECURITY_HEADERS_AGENT_ID] is execute_web_security_headers



@pytest.mark.anyio
async def test_dispatch_routes_web_security_headers_action_to_matching_agent():
    asset_agent = Agent(
        id="agent-asset-action",
        name="Asset Inventory",
        capabilities=["asset_inventory"],
    )
    headers_agent = Agent(
        id="agent-headers-action",
        name="Web Security Headers",
        capabilities=["web_security_headers", "http_security_headers"],
    )
    service = make_orchestrator(
        [asset_agent, headers_agent],
        [asset_agent.id, headers_agent.id],
    )

    result = await service.dispatch(
        TaskCreate(
            title="Action-based web security headers routing",
            input={"action": "web_security_headers"},
        )
    )

    assert result.agent_id == headers_agent.id


@pytest.mark.anyio
async def test_dispatch_fails_closed_when_action_has_no_matching_agent():
    asset_agent = Agent(
        id="agent-asset-only",
        name="Asset Inventory",
        capabilities=["asset_inventory"],
    )
    service = make_orchestrator([asset_agent], [asset_agent.id])

    with pytest.raises(OrchestrationError, match="No eligible idle agent"):
        await service.dispatch(
            TaskCreate(
                title="Unsupported network audit executor",
                input={"action": "network_audit"},
            )
        )

    assert service.tasks.created == []
