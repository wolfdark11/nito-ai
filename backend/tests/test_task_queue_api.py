from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.api import tasks as tasks_api
from app.models.task import Task


class FakeTaskManager:
    def __init__(self, task=None):
        self.task = task or Task(id="queue-test-task", title="Queue test")
        self.status = self.task.status
        self.transitions = []

    def get_task(self, task_id):
        return self.task if task_id == self.task.id else None

    def update_status(self, task_id, status):
        self.transitions.append(status)
        self.status = status
        return self.task.model_copy(update={"status": status})


class FakeExecutionEngine:
    def __init__(self, error=None):
        self.error = error
        self.enqueued = []

    async def enqueue_task(self, task_id):
        if self.error:
            raise self.error
        self.enqueued.append(task_id)


@pytest.mark.anyio
async def test_queue_task_marks_task_cancelled_when_enqueue_fails(monkeypatch):
    manager = FakeTaskManager()
    engine = FakeExecutionEngine(error=RuntimeError("engine is stopping"))
    monkeypatch.setattr(tasks_api, "task_manager", manager)
    monkeypatch.setattr(tasks_api, "execution_engine", engine)

    with pytest.raises(HTTPException) as error:
        await tasks_api.queue_task(manager.task.id)

    assert error.value.status_code == 400
    assert manager.transitions == ["queued", "cancelled"]
    assert manager.status == "cancelled"
    assert engine.enqueued == []


@pytest.mark.anyio
async def test_queue_task_returns_queued_task_after_success(monkeypatch):
    manager = FakeTaskManager()
    engine = FakeExecutionEngine()
    monkeypatch.setattr(tasks_api, "task_manager", manager)
    monkeypatch.setattr(tasks_api, "execution_engine", engine)

    result = await tasks_api.queue_task(manager.task.id)

    assert result.status == "queued"
    assert manager.status == "queued"
    assert engine.enqueued == [manager.task.id]
    assert manager.transitions == ["queued"]


@pytest.mark.anyio
async def test_queue_task_returns_404_for_unknown_task(monkeypatch):
    manager = FakeTaskManager()
    engine = FakeExecutionEngine()
    monkeypatch.setattr(tasks_api, "task_manager", manager)
    monkeypatch.setattr(tasks_api, "execution_engine", engine)

    with pytest.raises(HTTPException) as error:
        await tasks_api.queue_task("missing-task")

    assert error.value.status_code == 404
    assert manager.transitions == []
    assert engine.enqueued == []
