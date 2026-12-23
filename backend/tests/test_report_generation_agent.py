import pytest

from app.agents.registry import Agent
from app.agents.report_generation import (
    AGENT_CAPABILITIES,
    AGENT_ID,
    execute_report_generation,
    register_report_generation,
)
from app.models.task import Task, TaskCreate


@pytest.mark.anyio
async def test_report_generation_builds_deterministic_severity_summary():
    task = Task(
        title="Generate assessment report",
        input={
            "action": "report_generation",
            "parameters": {
                "target": "example.test",
                "findings": [
                    {
                        "title": "Missing content security policy",
                        "severity": "high",
                        "description": "The response does not include CSP.",
                        "recommendation": "Define a restrictive content security policy.",
                    },
                    {
                        "title": "Missing referrer policy",
                        "severity": "low",
                    },
                ],
            },
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )

    assert result["success"] is True
    assert result["output"]["finding_count"] == 2
    assert result["output"]["severity_counts"] == {
        "critical": 0,
        "high": 1,
        "medium": 0,
        "low": 1,
        "info": 0,
    }
    assert "# Security Assessment Report" in result["output"]["report_markdown"]
    assert "Missing content security policy" in result["output"]["report_markdown"]


@pytest.mark.anyio
async def test_report_generation_escapes_untrusted_markdown_structure():
    task = Task(
        title="Generate escaped report",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [
                    {
                        "title": "Injected ](https://invalid.test) title",
                        "severity": "info",
                        "description": "line one\n## forged heading",
                    }
                ],
            },
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )
    report = result["output"]["report_markdown"]

    assert "Injected \\]" in report
    assert "line one ## forged heading" in report
    assert "\n## forged heading" not in report


@pytest.mark.anyio
async def test_report_generation_rejects_unknown_severity():
    task = Task(
        title="Reject invalid report",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [{"title": "Invalid severity", "severity": "urgent"}],
            },
        },
    )

    with pytest.raises(ValueError, match="valid findings"):
        await execute_report_generation(
            Agent(id=AGENT_ID, name="Report Generator"), task
        )


def test_report_generation_registration_is_repeatable():
    class FakeRegistry:
        def __init__(self):
            self.agent = None
            self.updates = []

        def get(self, agent_id):
            assert agent_id == AGENT_ID
            return self.agent

        def register(self, agent):
            self.agent = agent

        def update_capabilities(self, agent_id, capabilities):
            self.updates.append((agent_id, capabilities))

    class FakeEngine:
        def __init__(self):
            self.executors = {}

        def register_executor(self, agent_id, executor):
            self.executors[agent_id] = executor

    registry = FakeRegistry()
    engine = FakeEngine()

    register_report_generation(registry, engine)
    register_report_generation(registry, engine)

    assert registry.agent.id == AGENT_ID
    assert registry.agent.capabilities == AGENT_CAPABILITIES
    assert engine.executors[AGENT_ID] is execute_report_generation
    assert registry.updates == []



@pytest.mark.anyio
async def test_report_action_is_routable_to_registered_agent():
    from app.services.orchestrator import AgentOrchestrator
    from app.models.task import TaskCreate

    class FakeRegistry:
        def __init__(self, agent):
            self.agent = agent

        def list_all(self):
            return [self.agent]

    class FakeExecutors:
        def get(self, agent_id):
            return execute_report_generation if agent_id == AGENT_ID else None

    class FakeTasks:
        def __init__(self):
            self.created = None

        def create_task(self, data):
            self.created = Task(**data.model_dump())
            return self.created

        def list_all_tasks(self, status=None):
            if self.created is None or (
                status is not None and self.created.status != status
            ):
                return []
            return [self.created]

        def update_status(self, task_id, status, **kwargs):
            self.created = self.created.model_copy(
                update={"status": status, **kwargs}
            )
            return self.created

        def get_task(self, task_id):
            return self.created

        def delete_task(self, task_id):
            self.created = None
            return True

    class FakeEngine:
        def __init__(self):
            self.enqueued = []

        async def enqueue_task(self, task_id):
            self.enqueued.append(task_id)

    agent = Agent(
        id=AGENT_ID,
        name="Report Generator",
        capabilities=AGENT_CAPABILITIES,
    )
    tasks = FakeTasks()
    engine = FakeEngine()
    orchestrator = AgentOrchestrator(
        agent_registry=FakeRegistry(agent),
        executors=FakeExecutors(),
        tasks=tasks,
        engine=engine,
    )

    dispatched = await orchestrator.dispatch(
        TaskCreate(
            title="Generate a security report",
            input={
                "action": "report_generation",
                "parameters": {
                    "target": "example.test",
                    "findings": [],
                },
            },
        )
    )

    assert dispatched.agent_id == AGENT_ID
    assert dispatched.status == "queued"
    assert engine.enqueued == [dispatched.id]



@pytest.mark.anyio
async def test_report_includes_completed_dependency_outputs():
    task = Task(
        title="Generate report from orchestration results",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [],
            },
            "dependency_results": {
                "inventory": {
                    "task_id": "inventory-task",
                    "agent_id": "inventory-agent",
                    "result": {
                        "success": True,
                        "summary": "Inventory completed",
                        "output": {"asset_count": 3},
                    },
                }
            },
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )
    report = result["output"]["report_markdown"]

    assert "## Dependency Results" in report
    assert "Inventory completed" in report
    assert '"asset_count": 3' in report



@pytest.mark.anyio
async def test_report_agent_normalizes_missing_security_headers():
    task = Task(
        title="Report missing HTTPS headers",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [],
            },
            "dependency_results": {
                "headers": {
                    "task_id": "headers-task",
                    "agent_id": "headers-agent",
                    "result": {
                        "success": True,
                        "summary": "Retrieved HTTPS security headers",
                        "output": {
                            "missing_security_headers": [
                                "content-security-policy"
                            ]
                        },
                    },
                }
            },
        },
    )

    result = await execute_report_generation(
        Agent(id=AGENT_ID, name="Report Generator"), task
    )

    assert result["output"]["finding_count"] == 1
    assert "Missing security header: content-security-policy" in (
        result["output"]["report_markdown"]
    )



def test_task_create_reserves_dependency_results_for_orchestration():
    with pytest.raises(ValueError, match="reserved for trusted orchestration"):
        TaskCreate(
            title="Reject caller-supplied dependency context",
            input={"dependency_results": {}},
        )

    with pytest.raises(ValueError, match="cannot be supplied in task parameters"):
        TaskCreate(
            title="Reject nested dependency context",
            input={"parameters": {"dependency_results": {}}},
        )


@pytest.mark.anyio
async def test_existing_task_dispatch_preserves_trusted_dependency_results():
    from app.services.orchestrator import AgentOrchestrator

    dependency_results = {
        "configuration": {
            "task_id": "configuration-task",
            "agent_id": "configuration-agent",
            "result": {
                "success": True,
                "summary": "Configuration reviewed",
                "output": {"findings": []},
            },
        }
    }

    class FakeRegistry:
        def __init__(self, agent):
            self.agent = agent

        def list_all(self):
            return [self.agent]

    class FakeExecutors:
        def get(self, agent_id):
            return execute_report_generation if agent_id == AGENT_ID else None

    class FakeTasks:
        def __init__(self):
            self.task = Task(
                id="report-task",
                title="Generate report",
                input={
                    "action": "report_generation",
                    "parameters": {
                        "target": "example.test",
                        "findings": [],
                    },
                    "dependency_results": dependency_results,
                },
            )

        def get_task(self, task_id):
            return self.task if task_id == self.task.id else None

        def list_all_tasks(self, status=None):
            if status is not None and self.task.status != status:
                return []
            return [self.task]

        def assign_agent(self, task_id, agent_id):
            self.task = self.task.model_copy(update={"agent_id": agent_id})
            return self.task

        def update_status(self, task_id, status):
            self.task = self.task.model_copy(update={"status": status})
            return self.task

    class FakeEngine:
        def __init__(self):
            self.enqueued = []

        async def enqueue_task(self, task_id):
            self.enqueued.append(task_id)

    agent = Agent(
        id=AGENT_ID,
        name="Report Generator",
        capabilities=AGENT_CAPABILITIES,
    )
    tasks = FakeTasks()
    engine = FakeEngine()
    orchestrator = AgentOrchestrator(
        agent_registry=FakeRegistry(agent),
        executors=FakeExecutors(),
        tasks=tasks,
        engine=engine,
    )

    dispatched = await orchestrator.dispatch_existing_task("report-task")

    assert dispatched.status == "queued"
    assert dispatched.agent_id == AGENT_ID
    assert dispatched.input["dependency_results"] == dependency_results
    assert engine.enqueued == ["report-task"]



@pytest.mark.anyio
async def test_report_generation_rejects_blank_target():
    task = Task(
        title="Reject blank report target",
        input={
            "parameters": {
                "target": "   ",
                "findings": [],
            },
        },
    )

    with pytest.raises(ValueError, match="valid findings"):
        await execute_report_generation(
            Agent(id=AGENT_ID, name="Report Generator"), task
        )



@pytest.mark.anyio
async def test_report_generation_rejects_dependency_results_for_another_target():
    task = Task(
        title="Reject mixed-target report",
        input={
            "parameters": {
                "target": "example.test",
                "findings": [],
            },
            "dependency_results": {
                "configuration": {
                    "task_id": "configuration-task",
                    "agent_id": "configuration-agent",
                    "result": {
                        "success": True,
                        "summary": "Configuration reviewed",
                        "output": {
                            "target": "other.example.test",
                            "findings": [],
                        },
                    },
                }
            },
        },
    )

    with pytest.raises(ValueError, match="does not match the report target"):
        await execute_report_generation(
            Agent(id=AGENT_ID, name="Report Generator"), task
        )
