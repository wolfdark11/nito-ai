import asyncio
from uuid import uuid4
import pytest

from app.agents.registry import Agent, registry
from app.core.execution_engine import ExecutionEngine
from app.models.task import TaskCreate
from app.services.task_manager import task_manager
from app.services.execution_history import execution_history


@pytest.mark.anyio
async def test_execution_engine_records_history():

    agent_id = f"nito-history-integration-agent-{uuid4()}"
    task_id = None

    engine = ExecutionEngine(max_workers=1)

    async def test_executor(agent, task):
        return {
            "agent_id": agent.id,
            "task_id": task.id,
            "result": "integration_success"
        }

    try:
        registry.register(
            Agent(
                id=agent_id,
                name="NITO History Integration Agent"
            )
        )

        engine.register_executor(
            agent_id,
            test_executor
        )

        task = task_manager.create_task(
            TaskCreate(
                title="History Integration Test",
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

        await engine.enqueue_task(task_id)

        await asyncio.wait_for(
            engine.queue.join(),
            timeout=5
        )

        saved_task = task_manager.get_task(task_id)

        assert saved_task.status == "completed"
        assert saved_task.result is not None

        history = execution_history.get_by_task(task_id)

        assert len(history) == 1

        record = history[0]

        assert record["agent_id"] == agent_id
        assert record["status"] == "completed"
        assert record["result"] is not None
        assert record["completed_at"] is not None

    finally:
        await engine.stop()

        if task_id is not None:
            with registry._connect() as conn:
                conn.execute(
                    "DELETE FROM execution_history WHERE task_id = ?",
                    (task_id,)
                )
            task_manager.delete_task(task_id)

        registry.update_status(agent_id, "idle")

        with registry._connect() as conn:
            conn.execute(
                "DELETE FROM agents WHERE id = ?",
                (agent_id,)
            )
