from app.agents.registry import Agent, registry
from app.models.task import TaskCreate
from app.services.task_manager import task_manager


def test_task_manager_persists_sanitized_error_messages():
    agent_id = "nito-error-sanitizer-test-agent"
    registry.register(Agent(id=agent_id, name="Error Sanitizer Test Agent"))
    task = None

    try:
        task = task_manager.create_task(TaskCreate(
            title="Error sanitizer persistence",
            agent_id=agent_id,
        ))
        task_manager.update_status(task.id, "queued")
        failed = task_manager.update_status(
            task.id,
            "failed",
            error="Executor rejected request api_key=do-not-persist-this",
        )

        assert failed.status == "failed"
        assert "do-not-persist-this" not in failed.error
        assert "[REDACTED]" in failed.error
    finally:
        if task is not None:
            task_manager.delete_task(task.id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
