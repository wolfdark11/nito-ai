from concurrent.futures import ThreadPoolExecutor

import pytest

from app.agents.registry import registry
from app.core.database import database
from app.models.task import TaskCreate
from app.services.task_manager import TaskManager


def test_cancellation_and_execution_start_are_serialized(tmp_path, monkeypatch):
    db_path = tmp_path / "cancel-race.sqlite3"
    monkeypatch.setattr(database, "db_path", db_path)
    monkeypatch.setattr(registry, "db_path", db_path)
    registry._initialize_database()
    database.initialize()

    manager = TaskManager()
    task = manager.create_task(TaskCreate(title="Cancellation race"))
    manager.update_status(task.id, "queued")

    def cancel():
        try:
            manager.cancel_before_execution(task.id)
            return "cancelled"
        except ValueError:
            return "conflict"

    def start():
        try:
            manager.update_status(task.id, "running")
            return "running"
        except ValueError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda fn: fn(), [cancel, start]))

    assert outcomes.count("conflict") == 1
    assert outcomes.count("cancelled") + outcomes.count("running") == 1
    assert manager.get_task(task.id).status in {"cancelled", "running"}
