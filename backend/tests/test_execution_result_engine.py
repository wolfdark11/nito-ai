import pytest

from app.agents.registry import Agent, registry
from app.core.execution_engine import ExecutionEngine
from app.models.task import TaskCreate
from app.services.execution_history import execution_history
from app.services.task_manager import task_manager


async def _run_executor_result(executor_result):
    agent_id = "nito-structured-result-agent"
    task_id = None
    engine = ExecutionEngine(max_workers=1)

    async def executor(agent, task):
        return executor_result

    try:
        registry.register(Agent(id=agent_id, name="Structured Result Agent"))
        engine.register_executor(agent_id, executor)
        task = task_manager.create_task(TaskCreate(
            title="Structured Result Test",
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
async def test_engine_persists_structured_executor_result():
    payload = {
        "success": True,
        "summary": "Defensive audit completed",
        "output": {"checks_passed": 4},
        "artifacts": [{
            "name": "audit-report",
            "kind": "report",
            "location": "reports/audit.json",
            "media_type": "application/json",
        }],
        "metadata": {"executor_version": "1.0"},
    }

    task, history = await _run_executor_result(payload)

    assert task.status == "completed"
    assert task.result == payload
    assert len(history) == 1
    assert history[0]["status"] == "completed"


@pytest.mark.anyio
async def test_engine_fails_task_when_executor_reports_unsuccessful_result():
    task, history = await _run_executor_result({
        "success": False,
        "summary": "A required validation did not pass",
    })

    assert task.status == "failed"
    assert task.error == "A required validation did not pass"
    assert len(history) == 1
    assert history[0]["status"] == "failed"
    assert history[0]["error"] == task.error


@pytest.mark.anyio
async def test_engine_fails_task_when_executor_returns_malformed_artifact():
    task, history = await _run_executor_result({
        "success": True,
        "artifacts": [{"name": "", "kind": "report"}],
    })

    assert task.status == "failed"
    assert len(history) == 1
    assert history[0]["status"] == "failed"
    assert "artifacts" in history[0]["error"]
