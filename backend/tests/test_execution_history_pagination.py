import pytest

from app.services.execution_history import ExecutionHistory


@pytest.mark.parametrize("limit", [0, 101, True])
def test_execution_history_rejects_invalid_page_size(limit):
    with pytest.raises(ValueError, match="between 1 and 100"):
        ExecutionHistory().get_by_task("task-1", limit=limit)


@pytest.mark.parametrize("before_id", [0, -1, True])
def test_execution_history_rejects_invalid_cursor(before_id):
    with pytest.raises(ValueError, match="positive integer"):
        ExecutionHistory().get_by_task("task-1", before_id=before_id)



def test_execution_history_rejects_invalid_agent_history_page_size():
    with pytest.raises(ValueError, match="between 1 and 100"):
        ExecutionHistory().get_by_agent("agent-1", limit=101)


def test_execution_history_rejects_invalid_agent_history_cursor():
    with pytest.raises(ValueError, match="positive integer"):
        ExecutionHistory().get_by_agent("agent-1", before_id=0)
