import pytest
import sqlite3

from app.agents.registry import Agent, registry
from app.core.database import database
from app.models.task import TaskCreate
from app.services.task_manager import TaskManager


def _prepare_isolated_database(tmp_path, monkeypatch):
    db_path = tmp_path / "active-agent-constraint.sqlite3"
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
    return TaskManager()


def test_database_rejects_two_running_tasks_for_one_agent(tmp_path, monkeypatch):
    tasks = _prepare_isolated_database(tmp_path, monkeypatch)
    agent_id = "single-running-agent"
    registry.register(Agent(id=agent_id, name="Single Running Agent"))

    first = tasks.create_task(TaskCreate(
        title="First active task",
        agent_id=agent_id,
    ))
    second = tasks.create_task(TaskCreate(
        title="Second active task",
        agent_id=agent_id,
    ))

    tasks.update_status(first.id, "queued")
    tasks.update_status(second.id, "queued")
    tasks.update_status(first.id, "running")

    with pytest.raises(sqlite3.IntegrityError):
        tasks.update_status(second.id, "running")

    assert tasks.get_task(first.id).status == "running"
    assert tasks.get_task(second.id).status == "queued"


def test_startup_fails_clearly_when_legacy_running_task_conflicts_exist(
    tmp_path,
    monkeypatch,
):
    tasks = _prepare_isolated_database(tmp_path, monkeypatch)
    agent_id = "legacy-conflicting-agent"
    registry.register(Agent(id=agent_id, name="Legacy Conflict Agent"))

    first = tasks.create_task(TaskCreate(
        title="Legacy active task one",
        agent_id=agent_id,
    ))
    second = tasks.create_task(TaskCreate(
        title="Legacy active task two",
        agent_id=agent_id,
    ))

    tasks.update_status(first.id, "queued")
    tasks.update_status(second.id, "queued")
    tasks.update_status(first.id, "running")
    with database.connect() as conn:
        conn.execute("DROP INDEX idx_tasks_one_running_task_per_agent")
    tasks.update_status(second.id, "running")

    with pytest.raises(RuntimeError, match="resolve existing running task conflicts"):
        database.initialize()
