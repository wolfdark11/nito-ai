from app.core.database import database
from app.models.plan import ExecutionPlan
from app.models.task import TaskCreate
from app.services.dashboard_summary import DashboardSummaryService
from app.services.orchestration_scheduler import OrchestrationScheduler
from app.services.plan_session_store import PlanSessionStore
from app.services.plan_store import PlanStore
from app.services.task_manager import TaskManager
from app.agents.registry import registry


def test_dashboard_task_metadata_marks_orchestration_managed_records(tmp_path, monkeypatch):
    db_path = tmp_path / "dashboard-task-ownership.sqlite3"
    monkeypatch.setattr(database, "db_path", db_path)
    monkeypatch.setattr(registry, "db_path", db_path)

    with registry._connect() as conn:
        conn.execute("""
            CREATE TABLE agents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                capabilities TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL CHECK(status IN ('idle', 'running', 'disabled')),
                created_at TEXT NOT NULL
            )
        """)
    database.initialize()

    tasks = TaskManager()
    managed_task = tasks.create_task(TaskCreate(
        title="Plan-managed task",
        input={"private": "must-not-be-returned"},
    ))
    regular_task = tasks.create_task(TaskCreate(title="Regular task"))

    plan = ExecutionPlan.model_validate({
        "plan_id": "task-ownership-plan",
        "goal": "Review a supplied configuration snapshot",
        "authorized_scope": "Static configuration data supplied by the operator",
        "authorization_confirmed": True,
        "steps": [{
            "id": "config_review",
            "title": "Review supplied configuration",
            "action": "configuration_audit",
        }],
    })
    store = PlanStore()
    store.create(plan)
    store.approve(
        plan.plan_id,
        approved_by="dashboard-operator",
        approval_note="Confirmed the supplied static review scope",
    )
    session = PlanSessionStore().create(plan.plan_id)
    run = OrchestrationScheduler().create_run(session.session_id)

    with database.connect() as conn:
        conn.execute(
            """
            INSERT INTO orchestration_step_tasks (run_id, step_id, task_id)
            VALUES (?, ?, ?)
            """,
            (run.run_id, "config_review", managed_task.id),
        )

    items = DashboardSummaryService().get_tasks(limit=10)
    by_id = {item.id: item for item in items}

    assert by_id[managed_task.id].orchestration_managed is True
    assert by_id[regular_task.id].orchestration_managed is False
    assert not hasattr(by_id[managed_task.id], "input")
    assert not hasattr(by_id[managed_task.id], "result")
    assert not hasattr(by_id[managed_task.id], "error")
    assert "must-not-be-returned" not in by_id[managed_task.id].model_dump_json()
