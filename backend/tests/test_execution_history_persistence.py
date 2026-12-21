
import json
from uuid import uuid4

from app.agents.registry import Agent, registry
from app.models.task import TaskCreate
from app.core.database import database
from app.services.task_manager import task_manager
from app.services.execution_history import execution_history


def test_execution_history_persists_after_reconnect():

    agent_id = f"nito-history-persistence-agent-{uuid4()}"
    task_id = None

    result = {
        "message": "Persistent execution",
        "success": True
    }

    try:
        registry.register(
            Agent(
                id=agent_id,
                name="NITO History Persistence Agent"
            )
        )

        task = task_manager.create_task(
            TaskCreate(
                title="History Persistence Test",
                agent_id=agent_id,
                input={"test": True}
            )
        )

        task_id = task.id

        execution_id = execution_history.create(
            task_id,
            agent_id
        )

        assert execution_history.complete(
            execution_id,
            result
        ) is True

        # First database connection is closed here.

        # Open a completely new database connection.
        with database.connect() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM execution_history
                WHERE id = ?
                """,
                (execution_id,)
            ).fetchone()

        assert row is not None

        record = dict(row)

        assert record["task_id"] == task_id
        assert record["agent_id"] == agent_id
        assert record["status"] == "completed"
        assert json.loads(record["result"]) == result
        assert record["completed_at"] is not None

    finally:
        if task_id is not None:
            with registry._connect() as conn:
                conn.execute("DELETE FROM execution_history WHERE task_id = ?", (task_id,))
            task_manager.delete_task(task_id)

        with registry._connect() as conn:
            conn.execute(
                "DELETE FROM agents WHERE id = ?",
                (agent_id,)
            )
