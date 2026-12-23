import pytest

from app.core.database import database
from app.models.plan import ExecutionPlan
from app.services.orchestration_scheduler import OrchestrationScheduler
from app.services.plan_execution_coordinator import PlanExecutionCoordinator
from app.services.plan_session_store import PlanSessionStore
from app.services.plan_store import PlanStore
from app.services.plan_task_materializer import PlanTaskMaterializer
from app.services.task_manager import TaskManager


def make_plan():
    return ExecutionPlan.model_validate({
        "plan_id": "coordinator-plan",
        "goal": "Audit the approved staging environment",
        "authorized_scope": "Company-owned staging assets only",
        "authorization_confirmed": True,
        "steps": [
            {
                "id": "inventory",
                "title": "Inventory approved assets",
                "action": "asset_inventory",
            },
            {
                "id": "configuration",
                "title": "Review configuration",
                "action": "configuration_audit",
                "depends_on": ["inventory"],
            },
        ],
    })


class CompletingOrchestrator:
    def __init__(self, tasks):
        self.tasks = tasks
        self.dispatched = []
        self.dispatched_tasks = []

    async def dispatch_existing_task(self, task_id):
        self.dispatched.append(task_id)
        self.dispatched_tasks.append(self.tasks.get_task(task_id))
        self.tasks.update_status(task_id, "queued")
        self.tasks.update_status(task_id, "running")
        return self.tasks.update_status(
            task_id,
            "completed",
            result={"success": True, "summary": "Completed by test executor"},
        )


class FailingOrchestrator:
    async def dispatch_existing_task(self, task_id):
        raise RuntimeError("No eligible test agent")


@pytest.fixture
def coordinator_context(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "db_path", tmp_path / "coordinator.sqlite3")
    database.initialize()
    with database.connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                capabilities TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'idle',
                created_at TEXT NOT NULL
            )
        """)

    plans = PlanStore()
    sessions = PlanSessionStore()
    scheduler = OrchestrationScheduler()
    materializer = PlanTaskMaterializer()
    tasks = TaskManager()
    plan = make_plan()
    plans.create(plan)
    plans.approve(
        plan.plan_id,
        approved_by="test-operator",
        approval_note="Reviewed ownership and authorized scope",
    )
    session = sessions.create(plan.plan_id)
    run = scheduler.create_run(session.session_id)
    materializer.materialize(run.run_id)
    return scheduler, materializer, tasks, run


@pytest.mark.anyio
async def test_coordinator_dispatches_steps_in_dependency_order(coordinator_context):
    scheduler, materializer, tasks, run = coordinator_context
    fake_orchestrator = CompletingOrchestrator(tasks)
    coordinator = PlanExecutionCoordinator(
        scheduler=scheduler,
        materializer=materializer,
        tasks=tasks,
        agent_orchestrator=fake_orchestrator,
    )

    first = await coordinator.advance(run.run_id)
    second = await coordinator.advance(run.run_id)
    final = await coordinator.advance(run.run_id)

    assert first.action == "dispatched"
    assert first.active_step_id == "inventory"
    assert second.action == "dispatched"
    assert second.active_step_id == "configuration"
    assert final.action == "completed"
    assert final.run.status == "completed"
    assert len(fake_orchestrator.dispatched) == 2
    second_task = fake_orchestrator.dispatched_tasks[1]
    assert second_task.input["dependency_results"]["inventory"]["result"] == {
        "success": True,
        "summary": "Completed by test executor",
        "output": {},
    }


@pytest.mark.anyio
async def test_coordinator_fails_run_and_cancels_unqueued_task(coordinator_context):
    scheduler, materializer, tasks, run = coordinator_context
    coordinator = PlanExecutionCoordinator(
        scheduler=scheduler,
        materializer=materializer,
        tasks=tasks,
        agent_orchestrator=FailingOrchestrator(),
    )

    result = await coordinator.advance(run.run_id)

    assert result.action == "failed"
    assert result.run.status == "failed"
    with database.connect() as conn:
        statuses = conn.execute(
            "SELECT status FROM tasks ORDER BY created_at, rowid"
        ).fetchall()
    assert [row["status"] for row in statuses] == ["cancelled", "cancelled"]


@pytest.mark.anyio
async def test_coordinator_requires_task_materialization_before_advancing(coordinator_context):
    scheduler, materializer, tasks, run = coordinator_context
    with database.connect() as conn:
        conn.execute(
            "DELETE FROM orchestration_step_tasks WHERE run_id = ?",
            (run.run_id,),
        )

    coordinator = PlanExecutionCoordinator(
        scheduler=scheduler,
        materializer=materializer,
        tasks=tasks,
        agent_orchestrator=CompletingOrchestrator(tasks),
    )

    with pytest.raises(ValueError, match="Materialize"):
        await coordinator.advance(run.run_id)

    unchanged = scheduler.get_run(run.run_id)
    assert unchanged.status == "ready"
    assert unchanged.ready_step_ids == ["inventory"]



def test_pending_task_dependency_enrichment_is_idempotent(coordinator_context):
    scheduler, materializer, tasks, run = coordinator_context
    task_id = materializer.get_task_id(run.run_id, "configuration")
    dependency_results = {
        "inventory": {
            "task_id": "inventory-task",
            "agent_id": "inventory-agent",
            "result": {"success": True, "summary": "Inventory complete"},
        }
    }

    first = tasks.update_pending_input(
        task_id,
        {"dependency_results": dependency_results},
    )
    second = tasks.update_pending_input(
        task_id,
        {"dependency_results": dependency_results},
    )

    assert first.input["dependency_results"] == dependency_results
    assert second.input["dependency_results"] == dependency_results

    with pytest.raises(ValueError, match="cannot replace existing fields"):
        tasks.update_pending_input(
            task_id,
            {"dependency_results": {"inventory": {"result": {"success": False}}}},
        )



def test_pending_task_enrichment_rejects_queued_tasks(coordinator_context):
    scheduler, materializer, tasks, run = coordinator_context
    task_id = materializer.get_task_id(run.run_id, "configuration")
    tasks.update_status(task_id, "queued")

    with pytest.raises(ValueError, match="Only pending tasks"):
        tasks.update_pending_input(
            task_id,
            {"dependency_results": {"inventory": {"result": {}}}},
        )


def test_pending_task_enrichment_enforces_payload_limits(coordinator_context):
    scheduler, materializer, tasks, run = coordinator_context
    task_id = materializer.get_task_id(run.run_id, "configuration")

    with pytest.raises(ValueError, match="cannot exceed"):
        tasks.update_pending_input(
            task_id,
            {"dependency_results": {"inventory": {"output": ["x" * 8000 for _ in range(9)]}}},
        )



@pytest.mark.anyio
async def test_coordinator_fails_closed_when_dependency_result_is_missing(coordinator_context):
    scheduler, materializer, tasks, run = coordinator_context
    first_step = scheduler.claim_next_ready_step(run.run_id)
    first_task_id = materializer.get_task_id(run.run_id, first_step.step_id)

    tasks.update_status(first_task_id, "queued")
    tasks.update_status(first_task_id, "running")
    tasks.update_status(first_task_id, "completed")
    scheduler.complete_step(run.run_id, first_step.step_id)

    coordinator = PlanExecutionCoordinator(
        scheduler=scheduler,
        materializer=materializer,
        tasks=tasks,
        agent_orchestrator=CompletingOrchestrator(tasks),
    )
    result = await coordinator.advance(run.run_id)

    assert result.action == "failed"
    assert result.run.status == "failed"
    assert result.run.steps[1].status == "failed"



class QueuedOrchestrator:
    def __init__(self, tasks):
        self.tasks = tasks
        self.dispatched = []

    async def dispatch_existing_task(self, task_id):
        self.dispatched.append(task_id)
        return self.tasks.update_status(task_id, "queued")


@pytest.mark.anyio
async def test_coordinator_resumes_after_restart_without_redispatching_queued_task(
    coordinator_context,
):
    scheduler, materializer, tasks, run = coordinator_context
    first_task_id = materializer.get_task_id(run.run_id, "inventory")
    first_orchestrator = QueuedOrchestrator(tasks)
    first_coordinator = PlanExecutionCoordinator(
        scheduler=scheduler,
        materializer=materializer,
        tasks=tasks,
        agent_orchestrator=first_orchestrator,
    )

    dispatched = await first_coordinator.advance(run.run_id)
    assert dispatched.action == "dispatched"
    assert first_orchestrator.dispatched == [first_task_id]

    # A new coordinator instance represents a backend process restart.
    resumed_orchestrator = QueuedOrchestrator(tasks)
    resumed_coordinator = PlanExecutionCoordinator(
        scheduler=scheduler,
        materializer=materializer,
        tasks=tasks,
        agent_orchestrator=resumed_orchestrator,
    )
    waiting = await resumed_coordinator.advance(run.run_id)

    assert waiting.action == "waiting"
    assert waiting.active_step_id == "inventory"
    assert resumed_orchestrator.dispatched == []
    assert tasks.get_task(first_task_id).status == "queued"

    tasks.update_status(first_task_id, "running")
    tasks.update_status(
        first_task_id,
        "completed",
        result={"success": True, "summary": "Recovered execution completed"},
    )

    next_step = await resumed_coordinator.advance(run.run_id)
    assert next_step.action == "dispatched"
    assert next_step.active_step_id == "configuration"
    assert resumed_orchestrator.dispatched == [
        materializer.get_task_id(run.run_id, "configuration")
    ]


@pytest.mark.anyio
async def test_failed_running_task_fails_run_and_cancels_dependent_task(
    coordinator_context,
):
    scheduler, materializer, tasks, run = coordinator_context
    first_step = scheduler.claim_next_ready_step(run.run_id)
    assert first_step.step_id == "inventory"
    first_task_id = materializer.get_task_id(run.run_id, "inventory")
    tasks.update_status(first_task_id, "queued")
    tasks.update_status(first_task_id, "running")
    tasks.update_status(first_task_id, "failed", error="Inventory executor failed")

    orchestrator = QueuedOrchestrator(tasks)
    coordinator = PlanExecutionCoordinator(
        scheduler=scheduler,
        materializer=materializer,
        tasks=tasks,
        agent_orchestrator=orchestrator,
    )

    result = await coordinator.advance(run.run_id)
    dependent_task_id = materializer.get_task_id(run.run_id, "configuration")

    assert result.action == "failed"
    assert result.run.status == "failed"
    assert result.run.steps[0].status == "failed"
    assert result.run.steps[1].status == "skipped"
    assert tasks.get_task(dependent_task_id).status == "cancelled"
    assert orchestrator.dispatched == []
