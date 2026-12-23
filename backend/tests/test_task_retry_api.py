import pytest
from fastapi import HTTPException

from app.api import tasks as tasks_api
from app.models.task import Task


class FakeTaskManager:
    def __init__(self, source=None):
        self.source = source
        self.created = []

    def get_task(self, task_id):
        if self.source is not None and self.source.id == task_id:
            return self.source
        return None

    def is_orchestration_managed(self, task_id):
        return task_id in getattr(self, "orchestration_task_ids", set())

    def create_task(self, data):
        self.created.append(data)
        return Task(
            id="new-retry-task",
            title=data.title,
            description=data.description,
            agent_id=data.agent_id,
            input=data.input,
            status="pending",
        )


@pytest.mark.parametrize("status", ["failed", "cancelled"])
def test_retry_task_creates_fresh_pending_copy(monkeypatch, status):
    source = Task(
        id="source-task",
        title="Original audit task",
        description="Approved staging inventory",
        agent_id="agent-1",
        status=status,
        input={"scope": "owned-staging"},
    )
    manager = FakeTaskManager(source)
    monkeypatch.setattr(tasks_api, "task_manager", manager)

    result = tasks_api.retry_task(source.id)

    assert result.id != source.id
    assert result.status == "pending"
    assert result.title == source.title
    assert result.agent_id == source.agent_id
    assert result.input == source.input
    assert len(manager.created) == 1


@pytest.mark.parametrize("status", ["pending", "queued", "running", "completed"])
def test_retry_task_rejects_non_terminal_failure_states(monkeypatch, status):
    source = Task(
        id="source-task",
        title="Original audit task",
        status=status,
    )
    manager = FakeTaskManager(source)
    monkeypatch.setattr(tasks_api, "task_manager", manager)

    with pytest.raises(HTTPException) as exc:
        tasks_api.retry_task(source.id)

    assert exc.value.status_code == 409
    assert manager.created == []


def test_retry_task_returns_404_for_unknown_source(monkeypatch):
    manager = FakeTaskManager()
    monkeypatch.setattr(tasks_api, "task_manager", manager)

    with pytest.raises(HTTPException) as exc:
        tasks_api.retry_task("missing-task")

    assert exc.value.status_code == 404
    assert manager.created == []



def test_retry_task_rejects_orchestration_managed_steps(monkeypatch):
    source = Task(
        id="source-plan-task",
        title="Failed orchestration step",
        status="failed",
        input={
            "plan_id": "plan-1",
            "run_id": "run-1",
            "step_id": "report",
            "dependency_results": {},
        },
    )
    manager = FakeTaskManager(source)
    manager.orchestration_task_ids = {source.id}
    monkeypatch.setattr(tasks_api, "task_manager", manager)

    with pytest.raises(HTTPException) as exc:
        tasks_api.retry_task(source.id)

    assert exc.value.status_code == 409
    assert "new plan run" in exc.value.detail
    assert manager.created == []



def test_retry_task_ignores_untrusted_run_id_metadata(monkeypatch):
    source = Task(
        id="ordinary-task",
        title="Failed ordinary task",
        status="failed",
        input={"run_id": "caller-supplied-value"},
    )
    manager = FakeTaskManager(source)
    monkeypatch.setattr(tasks_api, "task_manager", manager)

    result = tasks_api.retry_task(source.id)

    assert result.status == "pending"
    assert result.input == source.input
    assert len(manager.created) == 1
