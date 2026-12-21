from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from app.agents.registry import Agent, registry
from app.models.task import TaskCreate
from app.services.task_manager import task_manager


def _attempt(operation):
    try:
        operation()
        return "success"
    except ValueError:
        return "conflict"


def _cleanup_task(task):
    if task is None:
        return
    current = task_manager.get_task(task.id)
    if current is not None and current.status == "running":
        task_manager.update_status(task.id, "cancelled")
    task_manager.delete_task(task.id)


def test_concurrent_task_transitions_allow_only_one_winner():
    suffix = uuid4().hex
    agent_id = f"nito-atomic-transition-{suffix}"
    registry.register(Agent(id=agent_id, name="Atomic Transition Test Agent"))
    task = None

    try:
        task = task_manager.create_task(
            TaskCreate(title="Concurrent transition test", agent_id=agent_id)
        )
        task_manager.update_status(task.id, "queued")

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(
                _attempt,
                [
                    lambda: task_manager.update_status(task.id, "running"),
                    lambda: task_manager.update_status(
                        task.id, "failed", error="Concurrent failure test"
                    ),
                ],
            ))

        assert sorted(outcomes) == ["conflict", "success"]
        final_task = task_manager.get_task(task.id)
        assert final_task.status in {"running", "failed"}
    finally:
        _cleanup_task(task)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))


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
                _attempt,
                [
                    lambda: task_manager.assign_agent(task.id, first_agent_id),
                    lambda: task_manager.assign_agent(task.id, second_agent_id),
                ],
            ))

        assert sorted(outcomes) == ["conflict", "success"]
        assert task_manager.get_task(task.id).agent_id in {
            first_agent_id,
            second_agent_id,
        }
    finally:
        _cleanup_task(task)
        with registry._connect() as conn:
            conn.execute(
                "DELETE FROM agents WHERE id IN (?, ?)",
                (first_agent_id, second_agent_id),
            )
