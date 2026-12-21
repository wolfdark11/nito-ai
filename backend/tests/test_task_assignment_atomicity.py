from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from app.agents.registry import Agent, registry
from app.models.task import TaskCreate
from app.services.task_manager import task_manager


def _attempt_assignment(task_id, agent_id):
    try:
        task_manager.assign_agent(task_id, agent_id)
        return "success"
    except ValueError:
        return "conflict"


def test_concurrent_assignment_cannot_overwrite_agent():
    suffix = uuid4().hex
    first_agent_id = f"nito-atomic-assignment-a-{suffix}"
    second_agent_id = f"nito-atomic-assignment-b-{suffix}"
    registry.register(Agent(id=first_agent_id, name="Assignment Agent A"))
    registry.register(Agent(id=second_agent_id, name="Assignment Agent B"))
    task = None

    try:
        task = task_manager.create_task(
            TaskCreate(title="Concurrent assignment test")
        )

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(
                lambda agent_id: _attempt_assignment(task.id, agent_id),
                [first_agent_id, second_agent_id],
            ))

        assert sorted(outcomes) == ["conflict", "success"]
        assert task_manager.get_task(task.id).agent_id in {
            first_agent_id,
            second_agent_id,
        }
    finally:
        if task is not None:
            task_manager.delete_task(task.id)
        with registry._connect() as conn:
            conn.execute(
                "DELETE FROM agents WHERE id IN (?, ?)",
                (first_agent_id, second_agent_id),
            )
