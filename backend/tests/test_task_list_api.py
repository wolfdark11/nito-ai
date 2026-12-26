from app.api import tasks as tasks_api


class FakeTaskManager:
    def __init__(self):
        self.calls = []

    def list_tasks(self, status=None, *, limit=50, offset=0):
        self.calls.append((status, limit, offset))
        return []


def test_task_list_api_passes_bounded_pagination(monkeypatch):
    manager = FakeTaskManager()
    monkeypatch.setattr(tasks_api, "task_manager", manager)

    result = tasks_api.list_tasks(status="queued", limit=25, offset=50)

    assert result == []
    assert manager.calls == [("queued", 25, 50)]
