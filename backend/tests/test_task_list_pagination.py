import pytest

from app.services.task_manager import TaskManager


def test_task_manager_rejects_invalid_list_limit():
    with pytest.raises(ValueError, match="between 1 and 100"):
        TaskManager().list_tasks(limit=101)


def test_task_manager_rejects_invalid_list_offset():
    with pytest.raises(ValueError, match="between 0 and 10000"):
        TaskManager().list_tasks(offset=10001)


def test_task_manager_rejects_boolean_pagination_values():
    with pytest.raises(ValueError):
        TaskManager().list_tasks(limit=True)
    with pytest.raises(ValueError):
        TaskManager().list_tasks(offset=False)
