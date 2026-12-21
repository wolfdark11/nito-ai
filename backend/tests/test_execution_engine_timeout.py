import asyncio

import pytest

from app.agents.registry import Agent, registry
from app.core.execution_engine import ExecutionEngine
from app.models.task import TaskCreate
from app.services.execution_history import execution_history
from app.services.task_manager import task_manager


@pytest.mark.anyio
async def test_executor_timeout_fails_task_and_releases_agent():
    agent_id = "nito-executor-timeout-agent"
    task_id = None
    cancellation_observed = False
    engine = ExecutionEngine(max_workers=1, executor_timeout_seconds=0.02)

    async def slow_executor(agent, task):
        nonlocal cancellation_observed
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancellation_observed = True
            raise

    try:
        registry.register(Agent(id=agent_id, name="Executor Timeout Agent"))
        engine.register_executor(agent_id, slow_executor)
        task = task_manager.create_task(TaskCreate(
            title="Executor Timeout Test",
            agent_id=agent_id,
            input={"test": True},
        ))
        task_id = task.id
        task_manager.update_status(task_id, "queued")

        await engine.start()
        await asyncio.wait_for(engine.queue.join(), timeout=2)

        failed_task = task_manager.get_task(task_id)
        updated_agent = registry.get(agent_id)
        history = execution_history.get_by_task(task_id)

        assert failed_task.status == "failed"
        assert failed_task.error == "Executor timed out after 0.02 seconds"
        assert updated_agent.status == "idle"
        assert cancellation_observed is True
        assert len(history) == 1
        assert history[0]["status"] == "failed"
        assert history[0]["error"] == failed_task.error
    finally:
        await engine.stop()
        if task_id:
            with registry._connect() as conn:
                conn.execute("DELETE FROM execution_history WHERE task_id = ?", (task_id,))
            task_manager.delete_task(task_id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan"), True])
def test_executor_timeout_configuration_must_be_finite_and_positive(timeout):
    with pytest.raises(ValueError, match="executor_timeout_seconds"):
        ExecutionEngine(executor_timeout_seconds=timeout)
