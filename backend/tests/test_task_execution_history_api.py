import pytest
from datetime import datetime, timezone
from fastapi import HTTPException

from app.api import tasks as tasks_api
from app.models.execution import ExecutionHistoryRecord
from app.models.task import Task


class FakeTaskManager:
    def __init__(self, task=None):
        self.task = task

    def get_task(self, task_id):
        if self.task is not None and self.task.id == task_id:
            return self.task
        return None


class FakeExecutionHistory:
    def __init__(self, records=None, error=None):
        self.records = records or []
        self.error = error
        self.calls = []

    def get_by_task(self, task_id, *, limit=50, before_id=None):
        self.calls.append((task_id, limit, before_id))
        if self.error:
            raise self.error
        return self.records


def test_task_history_endpoint_returns_typed_audit_records(monkeypatch):
    task = Task(id="history-task", title="History task")
    records = [{
        "id": 1,
        "task_id": task.id,
        "agent_id": "history-agent",
        "status": "completed",
        "started_at": datetime(2026, 12, 21, 10, 0, tzinfo=timezone.utc),
        "completed_at": datetime(2026, 12, 21, 10, 0, 5, tzinfo=timezone.utc),
        "result": {"success": True, "summary": "Completed"},
        "error": None,
    }]
    monkeypatch.setattr(tasks_api, "task_manager", FakeTaskManager(task))
    monkeypatch.setattr(
        tasks_api,
        "execution_history",
        FakeExecutionHistory(records),
    )

    result = tasks_api.get_task_execution_history(task.id)
    validated = [ExecutionHistoryRecord.model_validate(item) for item in result]

    assert len(validated) == 1
    assert validated[0].status == "completed"
    assert validated[0].result["success"] is True


def test_task_history_endpoint_returns_404_for_missing_task(monkeypatch):
    monkeypatch.setattr(tasks_api, "task_manager", FakeTaskManager())
    monkeypatch.setattr(
        tasks_api,
        "execution_history",
        FakeExecutionHistory([{"id": 1}]),
    )

    with pytest.raises(HTTPException) as exc:
        tasks_api.get_task_execution_history("missing-task")

    assert exc.value.status_code == 404


def test_task_history_endpoint_hides_internal_errors(monkeypatch):
    task = Task(id="history-task", title="History task")
    monkeypatch.setattr(tasks_api, "task_manager", FakeTaskManager(task))
    monkeypatch.setattr(
        tasks_api,
        "execution_history",
        FakeExecutionHistory(error=RuntimeError("database password=secret")),
    )

    with pytest.raises(HTTPException) as exc:
        tasks_api.get_task_execution_history(task.id)

    assert exc.value.status_code == 500
    assert exc.value.detail == "Execution history could not be retrieved"
    assert "secret" not in exc.value.detail



def test_task_history_endpoint_passes_pagination_arguments(monkeypatch):
    task = Task(id="history-task", title="History task")
    history = FakeExecutionHistory([])
    monkeypatch.setattr(tasks_api, "task_manager", FakeTaskManager(task))
    monkeypatch.setattr(tasks_api, "execution_history", history)

    result = tasks_api.get_task_execution_history(
        task.id,
        limit=25,
        before_id=500,
    )

    assert result == []
    assert history.calls == [(task.id, 25, 500)]
