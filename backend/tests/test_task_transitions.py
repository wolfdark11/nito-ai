import pytest

from app.agents.registry import Agent, registry
from app.services.task_manager import task_manager
from app.models.task import TaskCreate


def test_invalid_transition_does_not_change_task():
    agent_id = "nito-transition-test-agent"
    registry.register(Agent(id=agent_id, name="NITO Transition Test Agent"))
    task = None

    try:
        task = task_manager.create_task(
            TaskCreate(
                title="Transition Security Test",
                description="Testing invalid transitions",
                agent_id=agent_id,
                input={}
            )
        )

        original_task = task_manager.get_task(task.id)

        with pytest.raises(ValueError, match="Invalid transition"):
            task_manager.update_status(task.id, "completed")

        updated_task = task_manager.get_task(task.id)

        assert updated_task.status == "pending"
        assert updated_task.started_at == original_task.started_at
        assert updated_task.completed_at == original_task.completed_at
    finally:
        if task is not None:
            task_manager.delete_task(task.id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))


def test_queued_task_can_fail_before_execution_starts():
    agent_id = "nito-queued-failure-transition-agent"
    registry.register(Agent(id=agent_id, name="Queued Failure Transition Agent"))
    task = None

    try:
        task = task_manager.create_task(TaskCreate(
            title="Queued Failure Transition",
            agent_id=agent_id,
        ))
        task_manager.update_status(task.id, "queued")

        failed = task_manager.update_status(
            task.id, "failed", error="Pre-execution validation failed"
        )

        assert failed.status == "failed"
        assert failed.error == "Pre-execution validation failed"
        assert failed.started_at is None
        assert failed.completed_at is not None
    finally:
        if task is not None:
            task_manager.delete_task(task.id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))


def test_concurrent_transitions_only_allow_one_stale_writer(monkeypatch):
    """Two callers reading the same state cannot both advance the task."""
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    from threading import Barrier

    from app.core.database import database

    agent_id = "nito-concurrent-transition-agent"
    registry.register(Agent(id=agent_id, name="Concurrent Transition Agent"))
    task = task_manager.create_task(
        TaskCreate(
            title="Concurrent Transition",
            description="Ensure stale writers cannot both advance a task",
            agent_id=agent_id,
            input={},
        )
    )

    barrier = Barrier(2)
    original_connect = database.connect

    class CursorProxy:
        def __init__(self, cursor, connection_proxy):
            self._cursor = cursor
            self._connection_proxy = connection_proxy

        def fetchone(self):
            row = self._cursor.fetchone()
            if (
                self._connection_proxy.should_synchronize
                and row is not None
            ):
                self._connection_proxy.should_synchronize = False
                barrier.wait(timeout=10)
            return row

        def __getattr__(self, name):
            return getattr(self._cursor, name)

    class ConnectionProxy:
        def __init__(self, connection):
            self._connection = connection
            self.should_synchronize = True

        def execute(self, sql, parameters=()):
            cursor = self._connection.execute(sql, parameters)
            if sql.strip().upper().startswith(
                "SELECT * FROM TASKS WHERE ID ="
            ):
                return CursorProxy(cursor, self)
            return cursor

        def __getattr__(self, name):
            return getattr(self._connection, name)

    @contextmanager
    def synchronized_connect():
        with original_connect() as connection:
            yield ConnectionProxy(connection)

    monkeypatch.setattr(database, "connect", synchronized_connect)

    def queue_task():
        try:
            return task_manager.update_status(task.id, "queued")
        except ValueError as exc:
            return exc

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: queue_task(), range(2)))

        successes = [item for item in results if not isinstance(item, ValueError)]
        failures = [item for item in results if isinstance(item, ValueError)]

        assert len(successes) == 1
        assert len(failures) == 1
        assert "concurrently" in str(failures[0]).lower()
        monkeypatch.setattr(database, "connect", original_connect)
        assert task_manager.get_task(task.id).status == "queued"
    finally:
        monkeypatch.setattr(database, "connect", original_connect)
        task_manager.delete_task(task.id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
