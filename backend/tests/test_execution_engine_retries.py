import pytest

from app.agents.registry import Agent, registry
from app.core.execution_engine import ExecutionEngine
from app.executors.errors import RetryableExecutionError
from app.models.task import TaskCreate
from app.services.execution_history import execution_history
from app.services.task_manager import task_manager


async def _execute_with_policy(executor, engine):
    agent_id = "nito-retry-policy-agent"
    task_id = None
    try:
        registry.register(Agent(id=agent_id, name="Retry Policy Agent"))
        engine.register_executor(agent_id, executor)
        task = task_manager.create_task(TaskCreate(
            title="Retry Policy Test",
            agent_id=agent_id,
            input={"test": True},
        ))
        task_id = task.id
        task_manager.update_status(task_id, "queued")
        await engine.start()
        await engine.queue.join()
        return task_manager.get_task(task_id), execution_history.get_by_task(task_id)
    finally:
        await engine.stop()
        if task_id:
            with registry._connect() as conn:
                conn.execute("DELETE FROM execution_history WHERE task_id = ?", (task_id,))
            task_manager.delete_task(task_id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))


@pytest.mark.anyio
async def test_retryable_executor_error_retries_and_records_each_attempt():
    calls = 0

    async def flaky_executor(agent, task):
        nonlocal calls
        calls += 1
        if calls < 3:
            raise RetryableExecutionError(f"temporary failure {calls}")
        return {"success": True, "attempt": calls}

    engine = ExecutionEngine(max_workers=1, max_retries=2, retry_delay_seconds=0)
    task, history = await _execute_with_policy(flaky_executor, engine)

    assert calls == 3
    assert task.status == "completed"
    assert task.result["attempt"] == 3
    assert [item["status"] for item in history] == ["completed", "failed", "failed"]


@pytest.mark.anyio
async def test_retry_exhaustion_marks_task_failed_and_preserves_attempts():
    calls = 0

    async def always_failing_executor(agent, task):
        nonlocal calls
        calls += 1
        raise RetryableExecutionError("temporary service unavailable")

    engine = ExecutionEngine(max_workers=1, max_retries=1, retry_delay_seconds=0)
    task, history = await _execute_with_policy(always_failing_executor, engine)

    assert calls == 2
    assert task.status == "failed"
    assert task.error == "temporary service unavailable"
    assert [item["status"] for item in history] == ["failed", "failed"]


@pytest.mark.anyio
async def test_non_retryable_executor_error_is_not_retried():
    calls = 0

    async def invalid_executor(agent, task):
        nonlocal calls
        calls += 1
        raise ValueError("invalid task input")

    engine = ExecutionEngine(max_workers=1, max_retries=3, retry_delay_seconds=0)
    task, history = await _execute_with_policy(invalid_executor, engine)

    assert calls == 1
    assert task.status == "failed"
    assert task.error == "invalid task input"
    assert len(history) == 1


def test_retry_policy_configuration_is_bounded():
    with pytest.raises(ValueError, match="max_retries"):
        ExecutionEngine(max_retries=-1)
    with pytest.raises(ValueError, match="max_retries"):
        ExecutionEngine(max_retries=11)
    with pytest.raises(ValueError, match="retry_backoff"):
        ExecutionEngine(retry_backoff=0.5)
    with pytest.raises(ValueError, match="retry_delay_seconds"):
        ExecutionEngine(retry_delay_seconds=-0.1)


@pytest.mark.anyio
async def test_executor_timeout_can_be_retried():
    import asyncio

    calls = 0

    async def slow_then_successful_executor(agent, task):
        nonlocal calls
        calls += 1
        if calls == 1:
            await asyncio.sleep(10)
        return {"success": True, "attempt": calls}

    engine = ExecutionEngine(
        max_workers=1,
        executor_timeout_seconds=0.02,
        max_retries=1,
        retry_delay_seconds=0,
    )
    task, history = await _execute_with_policy(slow_then_successful_executor, engine)

    assert calls == 2
    assert task.status == "completed"
    assert task.result["attempt"] == 2
    assert [item["status"] for item in history] == ["completed", "failed"]
