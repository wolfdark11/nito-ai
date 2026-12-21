
from uuid import uuid4

from app.agents.registry import Agent, registry
from app.models.task import TaskCreate
from app.services.task_manager import task_manager
from app.services.execution_history import execution_history


def test_execution_history_lifecycle():

    agent_id = f"nito-history-test-agent-{uuid4()}"
    task_id = None

    try:
        registry.register(
            Agent(
                id=agent_id,
                name="NITO History Test Agent"
            )
        )

        task = task_manager.create_task(
            TaskCreate(
                title="Execution History Test",
                agent_id=agent_id,
                input={"test": True}
            )
        )

        task_id = task.id

        # Test successful execution
        execution_id = execution_history.create(
            task_id,
            agent_id
        )

        records = execution_history.get_by_task(task_id)

        assert len(records) == 1
        assert records[0]["status"] == "running"
        assert records[0]["started_at"] is not None

        result = {
            "message": "Execution successful"
        }

        assert execution_history.complete(
            execution_id,
            result
        ) is True

        records = execution_history.get_by_task(task_id)

        completed_record = next(
            record for record in records
            if record["id"] == execution_id
        )

        assert completed_record["status"] == "completed"
        assert completed_record["result"] is not None
        assert completed_record["completed_at"] is not None
        assert completed_record["error"] is None

        # Test failed execution
        failed_execution_id = execution_history.create(
            task_id,
            agent_id
        )

        assert execution_history.fail(
            failed_execution_id,
            "Simulated history failure"
        ) is True

        records = execution_history.get_by_task(task_id)

        failed_record = next(
            record for record in records
            if record["id"] == failed_execution_id
        )

        assert failed_record["status"] == "failed"
        assert failed_record["error"] == "Simulated history failure"
        assert failed_record["completed_at"] is not None

        # Verify multiple executions are preserved
        assert len(records) == 2

    finally:
        if task_id:
            with registry._connect() as conn:
                conn.execute("DELETE FROM execution_history WHERE task_id = ?", (task_id,))
            task_manager.delete_task(task_id)

        with registry._connect() as conn:
            conn.execute(
                "DELETE FROM agents WHERE id = ?",
                (agent_id,)
            )
