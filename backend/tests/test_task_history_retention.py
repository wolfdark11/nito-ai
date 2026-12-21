import sqlite3

import pytest

from app.agents.registry import Agent, registry
from app.core.database import database
from app.models.task import TaskCreate
from app.services.execution_history import execution_history
from app.services.task_manager import task_manager


def test_task_with_execution_history_cannot_be_deleted():
    agent_id = "nito-preserve-history-agent"
    registry.register(Agent(id=agent_id, name="Preserve History Agent"))
    task = None

    try:
        task = task_manager.create_task(TaskCreate(
            title="Preserve execution history",
            agent_id=agent_id,
        ))
        execution_history.create(task.id, agent_id)

        with pytest.raises(ValueError, match="execution history"):
            task_manager.delete_task(task.id)

        assert task_manager.get_task(task.id) is not None
        assert len(execution_history.get_by_task(task.id)) == 1

        with pytest.raises(sqlite3.IntegrityError, match="execution history"):
            with database.connect() as conn:
                conn.execute("DELETE FROM tasks WHERE id = ?", (task.id,))
    finally:
        if task is not None:
            with database.connect() as conn:
                conn.execute(
                    "DELETE FROM execution_history WHERE task_id = ?",
                    (task.id,),
                )
            task_manager.delete_task(task.id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
