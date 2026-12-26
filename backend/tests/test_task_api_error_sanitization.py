import pytest
from fastapi import HTTPException

from app.api import tasks as tasks_api
from app.models.task import Task, TaskCreate


class FailingTaskManager:
    def __init__(self, error):
        self.error = error

    def create_task(self, data):
        raise self.error

    def list_tasks(self, status=None, *, limit=50, offset=0):
        raise self.error


class QueueTaskManager:
    def __init__(self):
        self.task = Task(id="sanitized-queue-task", title="Sanitized queue task")
        self.transitions = []

    def get_task(self, task_id):
        return self.task if task_id == self.task.id else None

    def update_status(self, task_id, status):
        self.transitions.append(status)
        return self.task.model_copy(update={"status": status})


class FailingExecutionEngine:
    async def enqueue_task(self, task_id):
        raise RuntimeError("Authorization: Bearer queue-secret-value")


def test_create_task_returns_sanitized_validation_error(monkeypatch):
    monkeypatch.setattr(
        tasks_api,
        "task_manager",
        FailingTaskManager(ValueError("Invalid api_key=private-value")),
    )

    with pytest.raises(HTTPException) as exc:
        tasks_api.create_task(TaskCreate(title="Valid task title"))

    assert exc.value.status_code == 400
    assert "private-value" not in exc.value.detail
    assert "[REDACTED]" in exc.value.detail


def test_create_task_hides_unexpected_internal_errors(monkeypatch):
    monkeypatch.setattr(
        tasks_api,
        "task_manager",
        FailingTaskManager(RuntimeError("database password=internal-secret")),
    )

    with pytest.raises(HTTPException) as exc:
        tasks_api.create_task(TaskCreate(title="Valid task title"))

    assert exc.value.status_code == 500
    assert exc.value.detail == "Task could not be created"
    assert "internal-secret" not in exc.value.detail


def test_list_tasks_hides_unexpected_internal_errors(monkeypatch):
    monkeypatch.setattr(
        tasks_api,
        "task_manager",
        FailingTaskManager(RuntimeError("database password=internal-secret")),
    )

    with pytest.raises(HTTPException) as exc:
        tasks_api.list_tasks()

    assert exc.value.status_code == 500
    assert exc.value.detail == "Tasks could not be listed"
    assert "internal-secret" not in exc.value.detail


@pytest.mark.anyio
async def test_queue_task_sanitizes_enqueue_error(monkeypatch):
    manager = QueueTaskManager()
    monkeypatch.setattr(tasks_api, "task_manager", manager)
    monkeypatch.setattr(
        tasks_api,
        "execution_engine",
        FailingExecutionEngine(),
    )

    with pytest.raises(HTTPException) as exc:
        await tasks_api.queue_task(manager.task.id)

    assert exc.value.status_code == 400
    assert "queue-secret-value" not in exc.value.detail
    assert "[REDACTED]" in exc.value.detail
    assert manager.transitions == ["queued", "cancelled"]
