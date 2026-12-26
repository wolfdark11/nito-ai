import pytest
from fastapi import HTTPException

from app.api import tasks as tasks_api
from app.models.task import Task


class FakeTaskManager:
    def __init__(self, task=None, race_status=None):
        self.task = task
        self.race_status = race_status
        self.transitions = []

    def cancel_before_execution(self, task_id):
        if self.task is None or self.task.id != task_id:
            return None
        # Simulate the worker winning the race before the atomic DB transition.
        if self.race_status is not None:
            self.task = self.task.model_copy(update={"status": self.race_status})
        if self.task.status not in {"pending", "queued"}:
            raise ValueError("Only pending or queued tasks can be cancelled")
        self.transitions.append("cancelled")
        self.task = self.task.model_copy(update={"status": "cancelled"})
        return self.task


@pytest.mark.parametrize("status", ["pending", "queued"])
def test_cancel_task_cancels_pending_or_queued_tasks(monkeypatch, status):
    manager = FakeTaskManager(Task(
        id="cancel-task",
        title="Cancelable task",
        status=status,
    ))
    monkeypatch.setattr(tasks_api, "task_manager", manager)

    result = tasks_api.cancel_task("cancel-task")

    assert result.status == "cancelled"
    assert manager.transitions == ["cancelled"]


@pytest.mark.parametrize("status", ["running", "completed", "failed", "cancelled"])
def test_cancel_task_rejects_tasks_that_cannot_be_cancelled(monkeypatch, status):
    manager = FakeTaskManager(Task(
        id="cancel-task",
        title="Non-cancelable task",
        status=status,
    ))
    monkeypatch.setattr(tasks_api, "task_manager", manager)

    with pytest.raises(HTTPException) as exc:
        tasks_api.cancel_task("cancel-task")

    assert exc.value.status_code == 409
    assert manager.transitions == []


def test_cancel_task_returns_404_for_unknown_task(monkeypatch):
    manager = FakeTaskManager()
    monkeypatch.setattr(tasks_api, "task_manager", manager)

    with pytest.raises(HTTPException) as exc:
        tasks_api.cancel_task("missing-task")

    assert exc.value.status_code == 404
    assert manager.transitions == []


def test_cancel_task_rejects_worker_winning_queued_to_running_race(monkeypatch):
    manager = FakeTaskManager(
        Task(id="cancel-race-task", title="Racing task", status="queued"),
        race_status="running",
    )
    monkeypatch.setattr(tasks_api, "task_manager", manager)

    with pytest.raises(HTTPException) as exc:
        tasks_api.cancel_task("cancel-race-task")

    assert exc.value.status_code == 409
    assert manager.task.status == "running"
    assert manager.transitions == []
