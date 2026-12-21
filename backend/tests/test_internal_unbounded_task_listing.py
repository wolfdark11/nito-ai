from uuid import uuid4

from app.models.task import TaskCreate
from app.services.task_manager import TaskManager


def test_internal_task_listing_can_return_more_than_one_api_page():
    manager = TaskManager()
    created = []

    try:
        for index in range(55):
            created.append(manager.create_task(TaskCreate(
                title=f"Internal unbounded listing {index} {uuid4().hex[:8]}",
            )))

        listed = manager.list_all_tasks()
        listed_ids = {task.id for task in listed}

        assert all(task.id in listed_ids for task in created)
    finally:
        for task in created:
            manager.delete_task(task.id)
