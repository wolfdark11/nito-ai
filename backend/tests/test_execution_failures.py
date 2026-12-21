
from uuid import uuid4

import pytest

from app.agents.registry import Agent, registry
from app.core.execution_engine import ExecutionEngine
from app.models.task import TaskCreate
from app.services.task_manager import task_manager
from app.services.execution_history import execution_history


@pytest.mark.anyio
async def test_executor_failure_marks_task_failed():

    agent_id = f"nito-failure-test-agent-{uuid4()}"
    task_id = None

    engine = ExecutionEngine(max_workers=2)

    async def failing_executor(agent, task):
        raise RuntimeError("Simulated executor failure")

    try:
        registry.register(
            Agent(
                id=agent_id,
                name="NITO Failure Test Agent"
            )
        )

        engine.register_executor(
            agent_id,
            failing_executor
        )

        task = task_manager.create_task(
            TaskCreate(
                title="Executor Failure Test",
                agent_id=agent_id,
                input={"test": True}
            )
        )

        task_id = task.id

        task_manager.update_status(
            task_id,
            "queued"
        )

        await engine.start()

        await engine.queue.join()

        failed_task = task_manager.get_task(task_id)
        updated_agent = registry.get(agent_id)

        assert failed_task.status == "failed"
        assert failed_task.error == "Simulated executor failure"
        assert updated_agent.status == "idle"

        history = execution_history.get_by_task(task_id)

        assert len(history) == 1

        record = history[0]

        assert record["agent_id"] == agent_id
        assert record["status"] == "failed"
        assert record["error"] == "Simulated executor failure"
        assert record["completed_at"] is not None

    finally:
        await engine.stop()

        if task_id:
            with registry._connect() as conn:
                conn.execute(
                    "DELETE FROM execution_history WHERE task_id = ?",
                    (task_id,)
                )
            task_manager.delete_task(task_id)

        with registry._connect() as conn:
            conn.execute(
                "DELETE FROM agents WHERE id = ?",
                (agent_id,)
            )
