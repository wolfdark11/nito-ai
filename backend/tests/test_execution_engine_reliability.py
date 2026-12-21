import asyncio
from uuid import uuid4

import pytest

from app.agents.registry import Agent, registry
from app.core.execution_engine import ExecutionEngine
from app.models.task import TaskCreate
from app.services.execution_history import execution_history
from app.services.task_manager import task_manager


@pytest.mark.anyio
async def test_start_recovers_interrupted_task_and_history():
    agent_id = f"nito-recovery-test-agent-{uuid4()}"
    task_id = None
    engine = ExecutionEngine(max_workers=1)

    try:
        registry.register(Agent(id=agent_id, name="NITO Recovery Test Agent"))
        task = task_manager.create_task(
            TaskCreate(title="Interrupted Execution Recovery", agent_id=agent_id)
        )
        task_id = task.id
        task_manager.update_status(task_id, "queued")
        task_manager.update_status(task_id, "running")
        execution_id = execution_history.create(task_id, agent_id)
        registry.update_status(agent_id, "running")

        await engine.start()

        recovered_task = task_manager.get_task(task_id)
        history = execution_history.get_by_task(task_id)
        recovered_agent = registry.get(agent_id)

        assert recovered_task.status == "failed"
        assert recovered_task.error == "Execution interrupted by backend restart"
        assert len(history) == 1
        assert history[0]["id"] == execution_id
        assert history[0]["status"] == "failed"
        assert history[0]["completed_at"] is not None
        assert recovered_agent.status == "idle"
    finally:
        await engine.stop()
        if task_id is not None:
            with registry._connect() as conn:
                conn.execute("DELETE FROM execution_history WHERE task_id = ?", (task_id,))
            task_manager.delete_task(task_id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))


@pytest.mark.anyio
async def test_stop_rejects_new_tasks_while_draining():
    agent_id = f"nito-stop-test-agent-{uuid4()}"
    task_ids = []
    engine = ExecutionEngine(max_workers=1)
    executor_started = asyncio.Event()
    release_executor = asyncio.Event()

    async def waiting_executor(agent, task):
        executor_started.set()
        await release_executor.wait()
        return {"success": True}

    try:
        registry.register(Agent(id=agent_id, name="NITO Stop Test Agent"))
        engine.register_executor(agent_id, waiting_executor)
        task = task_manager.create_task(
            TaskCreate(title="Stop Drain Existing Task", agent_id=agent_id)
        )
        task_ids.append(task.id)
        task_manager.update_status(task.id, "queued")
        await engine.start()
        await asyncio.wait_for(executor_started.wait(), timeout=5)

        stop_task = asyncio.create_task(engine.stop())
        await asyncio.sleep(0)

        second_task = task_manager.create_task(
            TaskCreate(title="Stop Drain Rejected Task", agent_id=agent_id)
        )
        task_ids.append(second_task.id)
        task_manager.update_status(second_task.id, "queued")

        with pytest.raises(RuntimeError, match="not running"):
            await engine.enqueue_task(second_task.id)

        release_executor.set()
        await asyncio.wait_for(stop_task, timeout=5)
        assert task_manager.get_task(task.id).status == "completed"
        assert task_manager.get_task(second_task.id).status == "queued"
    finally:
        release_executor.set()
        await engine.stop()
        with registry._connect() as conn:
            for task_id in task_ids:
                conn.execute("DELETE FROM execution_history WHERE task_id = ?", (task_id,))
        for task_id in task_ids:
            task_manager.delete_task(task_id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))


@pytest.mark.anyio
async def test_executor_cancellation_marks_task_and_history_cancelled():
    agent_id = f"nito-cancellation-test-agent-{uuid4()}"
    task_id = None
    engine = ExecutionEngine(max_workers=1)
    executor_started = asyncio.Event()
    never_release = asyncio.Event()

    async def waiting_executor(agent, task):
        executor_started.set()
        await never_release.wait()
        return {"success": True}

    try:
        registry.register(Agent(id=agent_id, name="NITO Cancellation Test Agent"))
        engine.register_executor(agent_id, waiting_executor)
        task = task_manager.create_task(
            TaskCreate(title="Cancellation Persistence Test", agent_id=agent_id)
        )
        task_id = task.id
        task_manager.update_status(task_id, "queued")

        await engine.start()
        await asyncio.wait_for(executor_started.wait(), timeout=5)

        worker = engine.workers[0]
        worker.cancel()
        result = await asyncio.gather(worker, return_exceptions=True)

        assert isinstance(result[0], asyncio.CancelledError)

        cancelled_task = task_manager.get_task(task_id)
        history = execution_history.get_by_task(task_id)
        updated_agent = registry.get(agent_id)

        assert cancelled_task.status == "cancelled"
        assert cancelled_task.error == "Execution cancelled"
        assert len(history) == 1
        assert history[0]["status"] == "cancelled"
        assert history[0]["error"] == "Execution cancelled"
        assert history[0]["completed_at"] is not None
        assert updated_agent.status == "idle"
    finally:
        await engine.stop()
        if task_id is not None:
            with registry._connect() as conn:
                conn.execute("DELETE FROM execution_history WHERE task_id = ?", (task_id,))
            task_manager.delete_task(task_id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
