from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

from app.api.orchestrator import (
    advance_orchestration_run,
    create_orchestration_run,
    create_plan_session,
    get_plan_session,
)
from app.models.session import PreparedPlanSession, PreparedSessionStep
from app.services.plan_session_store import plan_session_store


@pytest.mark.anyio
async def test_session_creation_requires_an_approved_plan(monkeypatch):
    def reject(_plan_id):
        raise PermissionError("Plan must be approved before session preparation")

    monkeypatch.setattr(plan_session_store, "create", reject)

    with pytest.raises(HTTPException) as exc:
        await create_plan_session("plan-id", principal="operator")

    assert exc.value.status_code == 403


@pytest.mark.anyio
async def test_session_creation_returns_prepared_non_executing_session(monkeypatch):
    expected = PreparedPlanSession(
        session_id="session-1",
        plan_id="plan-1",
        status="prepared",
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        steps=[
            PreparedSessionStep(
                step_id="inventory",
                title="Inventory assets",
                action="asset_inventory",
                depends_on=[],
                status="ready",
            )
        ],
        ready_step_ids=["inventory"],
        execution_started=False,
    )
    captured = {}

    def fake_create(plan_id):
        captured["plan_id"] = plan_id
        return expected

    monkeypatch.setattr(plan_session_store, "create", fake_create)
    result = await create_plan_session("plan-1", principal="operator")

    assert result == expected
    assert result.execution_started is False
    assert captured["plan_id"] == "plan-1"


def test_list_plan_sessions_returns_persisted_sessions(monkeypatch):
    from app.api import orchestrator as orchestrator_api

    expected = [object()]
    captured = {}

    class FakeSessionStore:
        def list_for_plan(self, plan_id, *, limit, offset):
            captured.update(plan_id=plan_id, limit=limit, offset=offset)
            return expected

    monkeypatch.setattr(orchestrator_api, "plan_session_store", FakeSessionStore())

    result = orchestrator_api.list_plan_sessions(
        "plan-1",
        limit=10,
        offset=20,
        principal="operator",
    )

    assert result == expected
    assert captured == {"plan_id": "plan-1", "limit": 10, "offset": 20}


def test_list_plan_sessions_returns_404_for_unknown_plan(monkeypatch):
    from app.api import orchestrator as orchestrator_api

    class FakeSessionStore:
        def list_for_plan(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(orchestrator_api, "plan_session_store", FakeSessionStore())

    with pytest.raises(HTTPException) as exc:
        orchestrator_api.list_plan_sessions("missing", principal="operator")

    assert exc.value.status_code == 404


@pytest.mark.anyio
async def test_get_session_returns_404_when_missing(monkeypatch):
    monkeypatch.setattr(plan_session_store, "get", lambda _session_id: None)

    with pytest.raises(HTTPException) as exc:
        await get_plan_session("missing", principal="operator")

    assert exc.value.status_code == 404


@pytest.mark.anyio
async def test_task_materialization_endpoint_returns_pending_tasks(monkeypatch):
    from app.api.orchestrator import materialize_plan_tasks
    from app.models.task import Task
    from app.services.plan_task_materializer import plan_task_materializer

    expected = [
        Task(
            id="task-1",
            title="Inventory assets",
            input={"action": "asset_inventory"},
        )
    ]
    captured = {}

    def fake_materialize(run_id):
        captured["run_id"] = run_id
        return expected

    monkeypatch.setattr(plan_task_materializer, "materialize", fake_materialize)
    result = await materialize_plan_tasks("run-1", principal="operator")

    assert result == expected
    assert result[0].status == "pending"
    assert captured["run_id"] == "run-1"


@pytest.mark.anyio
async def test_task_materialization_endpoint_rejects_unapproved_run(monkeypatch):
    from app.api.orchestrator import materialize_plan_tasks
    from app.services.plan_task_materializer import plan_task_materializer

    def reject(_run_id):
        raise PermissionError("An approved plan is required")

    monkeypatch.setattr(plan_task_materializer, "materialize", reject)

    with pytest.raises(HTTPException) as exc:
        await materialize_plan_tasks("run-1", principal="operator")

    assert exc.value.status_code == 403


@pytest.mark.anyio
async def test_create_run_endpoint_requires_approved_session(monkeypatch):
    from app.services.orchestration_scheduler import orchestration_scheduler

    def reject(_session_id):
        raise PermissionError("The session's plan is not approved")

    monkeypatch.setattr(orchestration_scheduler, "create_run", reject)

    with pytest.raises(HTTPException) as exc:
        await create_orchestration_run("session-id", principal="operator")

    assert exc.value.status_code == 403


@pytest.mark.anyio
async def test_advance_endpoint_returns_coordinator_progress(monkeypatch):
    from datetime import datetime, timezone

    from app.models.run import OrchestrationRun, PlanExecutionProgress
    from app.services.plan_execution_coordinator import plan_execution_coordinator

    run = OrchestrationRun(
        run_id="run-api",
        session_id="session-api",
        status="running",
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        updated_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        steps=[],
        ready_step_ids=[],
    )
    expected = PlanExecutionProgress(action="waiting", run=run)

    async def fake_advance(run_id):
        assert run_id == "run-api"
        return expected

    monkeypatch.setattr(plan_execution_coordinator, "advance", fake_advance)
    result = await advance_orchestration_run("run-api", principal="operator")

    assert result == expected
