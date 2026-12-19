
import pytest

from app.services.task_manager import task_manager
from app.models.task import TaskCreate


def test_invalid_transition_does_not_change_task():

    task = task_manager.create_task(
        TaskCreate(
            title="Transition Security Test",
            description="Testing invalid transitions",
          agent_id="nito-persistence-001",
            input={}
        )
    )

    original_task = task_manager.get_task(task.id)

    with pytest.raises(ValueError, match="Invalid transition"):
        task_manager.update_status(
            task.id,
            "completed"
        )

    updated_task = task_manager.get_task(task.id)

    assert updated_task.status == "pending"
    assert updated_task.started_at == original_task.started_at
    assert updated_task.completed_at == original_task.completed_at

    task_manager.delete_task(task.id)
