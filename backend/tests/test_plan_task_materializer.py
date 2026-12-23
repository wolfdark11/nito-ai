import pytest
from concurrent.futures import ThreadPoolExecutor

from app.core.database import database
from app.models.plan import ExecutionPlan
from app.models.task import TaskCreate
from app.services.orchestration_scheduler import OrchestrationScheduler
from app.services.plan_session_store import PlanSessionStore
from app.services.plan_store import PlanStore
from app.services.plan_task_materializer import PlanTaskMaterializer
from app.services.task_manager import TaskManager


def make_plan():
    return ExecutionPlan.model_validate({
        "plan_id": "materialize-plan",
        "goal": "Audit the approved staging environment",
        "authorized_scope": "Company-owned staging assets only",
        "authorization_confirmed": True,
        "steps": [
            {
                "id": "inventory",
                "title": "Inventory approved assets",
                "action": "asset_inventory",
                "input": {"asset_group": "staging"},
            },
            {
                "id": "configuration",
                "title": "Review configuration",
                "action": "configuration_audit",
                "depends_on": ["inventory"],
            },
        ],
    })


@pytest.fixture
def prepared_run(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "db_path", tmp_path / "materializer.sqlite3")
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
    plan = make_plan()
    plans.create(plan)
    plans.approve(
        plan.plan_id,
        approved_by="test-operator",
        approval_note="Reviewed ownership and authorized scope",
    )
    session = sessions.create(plan.plan_id)
    run = scheduler.create_run(session.session_id)
    return PlanTaskMaterializer(), run


def test_materializer_creates_pending_tasks_without_queueing(prepared_run):
    materializer, run = prepared_run

    tasks = materializer.materialize(run.run_id)

    assert len(tasks) == 2
    assert [task.status for task in tasks] == ["pending", "pending"]
    assert tasks[0].input["action"] == "asset_inventory"
    assert tasks[0].input["authorized_scope"] == "Company-owned staging assets only"
    assert tasks[0].input["parameters"] == {"asset_group": "staging"}
    assert tasks[1].input["depends_on"] == ["inventory"]

    with database.connect() as conn:
        rows = conn.execute(
            "SELECT status FROM tasks ORDER BY created_at, rowid"
        ).fetchall()
    assert all(row["status"] == "pending" for row in rows)


def test_materializer_rejects_duplicate_materialization(prepared_run):
    materializer, run = prepared_run
    materializer.materialize(run.run_id)

    with pytest.raises(ValueError, match="already been materialized"):
        materializer.materialize(run.run_id)


def test_materializer_rejects_unknown_run(prepared_run):
    materializer, _ = prepared_run

    with pytest.raises(LookupError, match="not found"):
        materializer.materialize("unknown-run")



def test_run_progress_includes_materialized_task_ids(prepared_run):
    materializer, run = prepared_run
    scheduler = OrchestrationScheduler()

    before_materialization = scheduler.get_run(run.run_id)
    assert all(step.task_id is None for step in before_materialization.steps)

    tasks = materializer.materialize(run.run_id)
    after_materialization = scheduler.get_run(run.run_id)

    assert [step.task_id for step in after_materialization.steps] == [
        task.id for task in tasks
    ]



def test_concurrent_materialization_is_atomic_and_only_succeeds_once(prepared_run):
    materializer, run = prepared_run

    def attempt():
        try:
            return materializer.materialize(run.run_id)
        except ValueError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: attempt(), range(2)))

    assert sum(isinstance(item, list) for item in outcomes) == 1
    assert outcomes.count("conflict") == 1

    with database.connect() as conn:
        task_count = conn.execute(
            "SELECT COUNT(*) AS count FROM orchestration_step_tasks WHERE run_id = ?",
            (run.run_id,),
        ).fetchone()["count"]
    assert task_count == 2



def test_materialized_task_identity_uses_persisted_mapping(prepared_run):
    materializer, run = prepared_run
    tasks = materializer.materialize(run.run_id)
    manager = TaskManager()

    ordinary = manager.create_task(
        TaskCreate(title="Ordinary failed task", input={"run_id": "untrusted"})
    )

    assert manager.is_orchestration_managed(tasks[0].id) is True
    assert manager.is_orchestration_managed(ordinary.id) is False
