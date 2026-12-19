
from app.services.task_manager import task_manager
from app.models.task import TaskCreate


def test_task_result_persistence():

    task = task_manager.create_task(
        TaskCreate(
            title="Persistence Test",
            description="Testing result persistence",
            input={"target": "localhost"}
        )
    )

    try:
        task_manager.update_status(
            task.id,
            "queued"
        )

        task_manager.update_status(
            task.id,
            "running"
        )

        expected_result = {
            "success": True,
            "message": "Execution completed",
            "data": {
                "target": "localhost"
            }
        }

        task_manager.update_status(
            task.id,
            "completed",
            result=expected_result
        )

        restored_task = task_manager.get_task(task.id)

        assert restored_task is not None
        assert restored_task.status == "completed"
        assert restored_task.result == expected_result
        assert restored_task.error is None

    finally:
        task_manager.delete_task(task.id)
