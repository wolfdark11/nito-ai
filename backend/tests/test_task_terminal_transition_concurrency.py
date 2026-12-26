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


def test_competing_terminal_transitions_allow_only_one_winner():
    suffix = uuid4().hex
    agent_id = f"nito-terminal-transition-{suffix}"
    registry.register(Agent(id=agent_id, name="Terminal Transition Test Agent"))
    task = None

    try:
        task = task_manager.create_task(
            TaskCreate(title="Competing terminal transition test", agent_id=agent_id)
        )
        task_manager.update_status(task.id, "queued")

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(
                _attempt,
                [
                    lambda: task_manager.update_status(
                        task.id, "failed", error="Terminal failure"
                    ),
                    lambda: task_manager.update_status(task.id, "cancelled"),
                ],
            ))

        assert sorted(outcomes) == ["conflict", "success"]
        final_task = task_manager.get_task(task.id)
        assert final_task.status in {"failed", "cancelled"}
    finally:
        if task is not None:
            task_manager.delete_task(task.id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
