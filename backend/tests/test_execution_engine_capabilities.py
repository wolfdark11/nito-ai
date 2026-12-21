import asyncio

import pytest

from app.agents.registry import Agent, registry
from app.core.execution_engine import ExecutionEngine
from app.models.task import TaskCreate
from app.services.execution_history import execution_history
from app.services.task_manager import task_manager


@pytest.mark.anyio
async def test_execution_revalidates_capabilities_after_task_is_queued():
    agent_id = "nito-capability-recheck-agent"
    task_id = None
    engine = ExecutionEngine(max_workers=1)
    executor_called = False

    async def test_executor(agent, task):
        nonlocal executor_called
        executor_called = True
        return {"success": True}

    try:
        registry.register(
            Agent(
                id=agent_id,
                name="Capability Recheck Agent",
                capabilities=["web_audit"],
            )
        )
        engine.register_executor(agent_id, test_executor)

        task = task_manager.create_task(
            TaskCreate(
                title="Capability recheck after queue",
                agent_id=agent_id,
                input={"required_capabilities": ["web_audit"]},
            )
        )
        task_id = task.id
        task_manager.update_status(task_id, "queued")

        # Simulate capability metadata changing after dispatch but before execution.
        registry.update_capabilities(agent_id, [])

        await engine.start()
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        failed_task = task_manager.get_task(task_id)
        assert failed_task.status == "failed"
        assert failed_task.error == (
            "Assigned agent no longer supports required capabilities"
        )
        assert executor_called is False
        assert execution_history.get_by_task(task_id) == []
    finally:
        await engine.stop()
        if task_id is not None:
            task_manager.delete_task(task_id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))


@pytest.mark.anyio
async def test_execution_rejects_malformed_required_capabilities():
    agent_id = "nito-malformed-capability-agent"
    task_id = None
    engine = ExecutionEngine(max_workers=1)
    executor_called = False

    async def test_executor(agent, task):
        nonlocal executor_called
        executor_called = True
        return {"success": True}

    try:
        registry.register(Agent(id=agent_id, name="Malformed Capability Agent"))
        engine.register_executor(agent_id, test_executor)
        task = task_manager.create_task(
            TaskCreate(
                title="Malformed capability requirements",
                agent_id=agent_id,
                input={"required_capabilities": "web_audit"},
            )
        )
        task_id = task.id
        task_manager.update_status(task_id, "queued")

        await engine.start()
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        failed_task = task_manager.get_task(task_id)
        assert failed_task.status == "failed"
        assert failed_task.error == (
            "required_capabilities must be a list of non-empty strings"
        )
        assert executor_called is False
        assert execution_history.get_by_task(task_id) == []
    finally:
        await engine.stop()
        if task_id is not None:
            task_manager.delete_task(task_id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
