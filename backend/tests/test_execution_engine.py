import asyncio

from uuid import uuid4

import pytest

from app.agents.registry import Agent, registry
from app.core.execution_engine import ExecutionEngine
from app.models.task import TaskCreate
from app.services.task_manager import task_manager


@pytest.mark.anyio
async def test_two_agents_execute_concurrently():

    agent_ids = [
        f"nito-test-agent-01-{uuid4()}",
        f"nito-test-agent-02-{uuid4()}"
    ]

    task_ids = []
    started_agents = set()
    active_agents = set()
    max_active = 0

    engine = ExecutionEngine(max_workers=2)

    async def test_executor(agent, task):
        nonlocal max_active

        active_agents.add(agent.id)
        started_agents.add(agent.id)

        max_active = max(
            max_active,
            len(active_agents)
        )

        await asyncio.sleep(0.3)

        active_agents.remove(agent.id)

        return {
            "agent_id": agent.id,
            "task_id": task.id,
            "status": "test_completed"
        }

    try:
        for index, agent_id in enumerate(agent_ids):
            registry.register(
                Agent(
                    id=agent_id,
                    name=f"NITO Test Agent {index + 1}"
                )
            )

            engine.register_executor(
                agent_id,
                test_executor
            )

            task = task_manager.create_task(
                TaskCreate(
                    title=f"Concurrency Test {index + 1}",
                    agent_id=agent_id,
                    input={"test": True}
                )
            )

            task_manager.update_status(
                task.id,
                "queued"
            )

            task_ids.append(task.id)

        await engine.start()

        await asyncio.wait_for(
            engine.queue.join(),
            timeout=5
        )

        assert len(started_agents) == 2
        assert max_active == 2

        for task_id in task_ids:
            task = task_manager.get_task(task_id)

            assert task.status == "completed"
            assert task.result is not None

    finally:
        await engine.stop()

@pytest.mark.anyio
async def test_execution_revalidates_action_capability_before_running_executor():
    agent_id = f"nito-action-revalidation-{uuid4()}"
    agent = Agent(
        id=agent_id,
        name="Asset Inventory Agent",
        capabilities=["asset_inventory"],
    )
    registry.register(agent)
    executor_called = False
    engine = ExecutionEngine(max_workers=1)

    async def should_not_run(agent, task):
        nonlocal executor_called
        executor_called = True
        return {"success": True, "summary": "unexpected execution"}

    engine.register_executor(agent_id, should_not_run)
    task = task_manager.create_task(
        TaskCreate(
            title="Action capability must be revalidated",
            agent_id=agent_id,
            input={"action": "network_audit"},
        )
    )
    task_manager.update_status(task.id, "queued")

    try:
        await engine.start()
        await asyncio.wait_for(engine.queue.join(), timeout=5)

        updated = task_manager.get_task(task.id)
        assert updated.status == "failed"
        assert "no longer supports required capabilities" in updated.error
        assert executor_called is False
    finally:
        await engine.stop()
