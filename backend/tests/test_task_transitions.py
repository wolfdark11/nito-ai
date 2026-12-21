import pytest

from app.agents.registry import Agent, registry
from app.services.task_manager import task_manager
from app.models.task import TaskCreate


def test_invalid_transition_does_not_change_task():
    agent_id = "nito-transition-test-agent"
    registry.register(Agent(id=agent_id, name="NITO Transition Test Agent"))
    task = None

    try:
        task = task_manager.create_task(
            TaskCreate(
                title="Transition Security Test",
                description="Testing invalid transitions",
                agent_id=agent_id,
                input={}
            )
        )

        original_task = task_manager.get_task(task.id)

        with pytest.raises(ValueError, match="Invalid transition"):
            task_manager.update_status(task.id, "completed")

        updated_task = task_manager.get_task(task.id)

        assert updated_task.status == "pending"
        assert updated_task.started_at == original_task.started_at
        assert updated_task.completed_at == original_task.completed_at
    finally:
        if task is not None:
            task_manager.delete_task(task.id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))


def test_queued_task_can_fail_before_execution_starts():
    agent_id = "nito-queued-failure-transition-agent"
    registry.register(Agent(id=agent_id, name="Queued Failure Transition Agent"))
    task = None

    try:
        task = task_manager.create_task(TaskCreate(
            title="Queued Failure Transition",
            agent_id=agent_id,
        ))
        task_manager.update_status(task.id, "queued")

        failed = task_manager.update_status(
            task.id, "failed", error="Pre-execution validation failed"
        )

        assert failed.status == "failed"
        assert failed.error == "Pre-execution validation failed"
        assert failed.started_at is None
        assert failed.completed_at is not None
    finally:
        if task is not None:
            task_manager.delete_task(task.id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
