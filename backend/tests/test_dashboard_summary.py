from datetime import datetime, timedelta, timezone
from app.agents.registry import Agent, registry
from app.core.database import database
from app.models.plan import ExecutionPlan
from app.models.task import TaskCreate
from app.services.dashboard_summary import DashboardSummaryService
from app.services.execution_history import ExecutionHistory
from app.services.orchestration_scheduler import OrchestrationScheduler
from app.services.plan_session_store import PlanSessionStore
from app.services.plan_store import PlanStore
from app.services.task_manager import TaskManager


def test_dashboard_summary_aggregates_persisted_operational_counts(
    tmp_path,
    monkeypatch,
):
    db_path = tmp_path / "dashboard.sqlite3"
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
    registry.register(Agent(id="dashboard-agent", name="Dashboard Agent"))

    tasks = TaskManager()
    task = tasks.create_task(TaskCreate(
        title="Dashboard summary task",
        agent_id="dashboard-agent",
        input={"authorization_header": "must-not-appear-in-dashboard"},
    ))
    tasks.update_status(task.id, "queued")

    plans = PlanStore()
    pending_plan = ExecutionPlan.model_validate({
        "plan_id": "dashboard-pending-plan",
        "goal": "Review approved staging assets",
        "authorized_scope": "Company-owned staging environment",
        "steps": [{
            "id": "inventory",
            "title": "Inventory staging assets",
            "action": "asset_inventory",
            "input": {"authorization_header": "must-not-appear-in-dashboard"},
        }],
    })
    approved_plan = ExecutionPlan.model_validate({
        "plan_id": "dashboard-approved-plan",
        "goal": "Review approved production inventory",
        "authorized_scope": "Company-owned production inventory",
        "authorization_confirmed": True,
        "steps": [{
            "id": "inventory",
            "title": "Inventory approved assets",
            "action": "asset_inventory",
        }],
    })
    plans.create(pending_plan)
    plans.create(approved_plan)
    plans.approve(
        approved_plan.plan_id,
        approved_by="dashboard-operator",
        approval_note="Confirmed ownership and authorized scope",
    )

    session = PlanSessionStore().create(approved_plan.plan_id)
    run = OrchestrationScheduler().create_run(session.session_id)
    assert run.status == "ready"

    execution_id = ExecutionHistory().create(task.id, "dashboard-agent")

    summary = DashboardSummaryService().get_summary()

    assert summary.agents["total"] == 1
    assert summary.agents["idle"] == 1
    assert summary.tasks["total"] == 1
    assert summary.tasks["queued"] == 1
    assert summary.plans["total"] == 2
    assert summary.plans["pending_approval"] == 1
    assert summary.plans["approved"] == 1
    assert summary.runs["ready"] == 1
    assert summary.executions["running"] == 1

    assert summary.execution_engine.is_running is False
    assert summary.execution_engine.queue_size == 0
    assert summary.execution_engine.worker_count == 0
    assert summary.execution_engine.max_workers >= 1

    activity = DashboardSummaryService().get_recent_activity(limit=10)
    assert {item.activity_type for item in activity} == {"task", "orchestration_run"}
    assert all(item.activity_id for item in activity)

    service = DashboardSummaryService()
    first_page = service.get_recent_activity(limit=1, offset=0)
    second_page = service.get_recent_activity(limit=1, offset=1)

    assert len(first_page) == 1
    assert len(second_page) == 1
    assert first_page[0].activity_id != second_page[0].activity_id
    assert {first_page[0].activity_id, second_page[0].activity_id} == {
        item.activity_id for item in activity
    }

    task_activity = service.get_recent_activity(activity_type="task")
    run_activity = service.get_recent_activity(activity_type="orchestration_run")
    assert all(item.activity_type == "task" for item in task_activity)
    assert all(item.activity_type == "orchestration_run" for item in run_activity)
    assert len(task_activity) == len(run_activity) == 1

    queued_activity = service.get_recent_activity(status="queued")
    ready_activity = service.get_recent_activity(status="ready")
    assert len(queued_activity) == len(ready_activity) == 1
    assert queued_activity[0].activity_type == "task"
    assert ready_activity[0].activity_type == "orchestration_run"

    earliest = min(item.created_at for item in activity)
    latest = max(item.created_at for item in activity)
    time_window_activity = service.get_recent_activity(
        created_after=earliest,
        created_before=latest,
    )
    assert {item.activity_id for item in time_window_activity} == {
        item.activity_id for item in activity
    }

    dashboard_matches = service.get_recent_activity(search="DASHBOARD SUMMARY")
    run_matches = service.get_recent_activity(search="orchestration")
    assert len(dashboard_matches) == 1
    assert dashboard_matches[0].activity_type == "task"
    assert len(run_matches) == 1
    assert run_matches[0].activity_type == "orchestration_run"
    assert service.get_recent_activity(search="%") == []

    unicode_task = tasks.create_task(TaskCreate(
        title="Straße inventory",
        agent_id="dashboard-agent",
    ))
    unicode_matches = service.get_recent_activity(search="STRASSE")
    assert [item.activity_id for item in unicode_matches] == [unicode_task.id]

    import pytest

    with pytest.raises(ValueError, match="offset must be between 0 and 10000"):
        service.get_recent_activity(offset=10001)
    with pytest.raises(ValueError, match="Unsupported recent activity type"):
        service.get_recent_activity(activity_type="agent")
    with pytest.raises(ValueError, match="Unsupported recent activity status"):
        service.get_recent_activity(status="unknown")
    with pytest.raises(ValueError, match="created_after must include a timezone"):
        service.get_recent_activity(created_after=earliest.replace(tzinfo=None))
    with pytest.raises(ValueError, match="must not be later"):
        service.get_recent_activity(
            created_after=latest + timedelta(seconds=1),
            created_before=earliest,
        )
    with pytest.raises(ValueError, match="search must not exceed 100 characters"):
        service.get_recent_activity(search="x" * 101)

    with database.connect() as conn:
        conn.execute(
            """
            UPDATE execution_history
            SET status = 'completed', completed_at = ?
            WHERE id = ?
            """,
            (datetime.now(timezone.utc).isoformat(), execution_id),
        )

    performance = DashboardSummaryService().get_agent_performance()
    assert len(performance) == 1
    assert performance[0].agent_id == "dashboard-agent"
    assert performance[0].total_executions == 1
    assert performance[0].completed == 1
    assert performance[0].success_rate == 1.0
    assert performance[0].average_duration_seconds is not None

    dashboard = DashboardSummaryService()
    dashboard_tasks = dashboard.get_tasks(limit=10)
    assert len(dashboard_tasks) == 2
    assert {item.id for item in dashboard_tasks} == {task.id, unicode_task.id}
    assert all(not hasattr(item, "input") for item in dashboard_tasks)
    assert all(not hasattr(item, "result") for item in dashboard_tasks)
    assert all(not hasattr(item, "error") for item in dashboard_tasks)
    assert "must-not-appear-in-dashboard" not in "".join(
        item.model_dump_json() for item in dashboard_tasks
    )

    dashboard_plans = dashboard.get_plans(limit=10)
    assert {item.plan_id for item in dashboard_plans} == {
        pending_plan.plan_id,
        approved_plan.plan_id,
    }
    assert all(item.executable is False for item in dashboard_plans)
    plans_by_id = {item.plan_id: item for item in dashboard_plans}
    assert plans_by_id[approved_plan.plan_id].latest_session_id == session.session_id
    assert plans_by_id[pending_plan.plan_id].latest_session_id is None
    assert all(
        not hasattr(step, "input")
        for item in dashboard_plans
        for step in item.steps
    )
    assert "must-not-appear-in-dashboard" not in (
        dashboard_plans[0].model_dump_json()
        + dashboard_plans[1].model_dump_json()
    )

    with database.connect() as conn:
        conn.execute(
            "UPDATE orchestration_session_run_steps SET error = ? WHERE run_id = ?",
            ("must-not-appear-in-dashboard-run", run.run_id),
        )

    dashboard_runs = dashboard.get_runs(limit=10)
    assert len(dashboard_runs) == 1
    assert dashboard_runs[0].run_id == run.run_id
    assert len(dashboard_runs[0].steps) == 1
    assert dashboard_runs[0].steps[0].step_id == "inventory"
    assert dashboard_runs[0].steps[0].status == "ready"
    assert all(not hasattr(step, "error") for step in dashboard_runs[0].steps)
    assert "must-not-appear-in-dashboard-run" not in (
        dashboard_runs[0].model_dump_json()
    )

