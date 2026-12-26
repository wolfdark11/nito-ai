from datetime import datetime, timezone

from app.agents.registry import Agent, registry
from app.core.database import database
from app.models.task import TaskCreate
from app.services.execution_history import execution_history
from app.services.task_manager import task_manager


def test_history_reads_sanitize_legacy_error_records(tmp_path, monkeypatch):
    db_path = tmp_path / "history-read-sanitization.sqlite3"
    monkeypatch.setattr(database, "db_path", db_path)
    monkeypatch.setattr(registry, "db_path", db_path)

    with registry._connect() as conn:
        conn.execute("""
            CREATE TABLE agents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                capabilities TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL CHECK(status IN ('idle', 'running', 'disabled')),
                created_at TEXT NOT NULL
            )
        """)
    database.initialize()

    agent_id = "legacy-history-agent"
    registry.register(Agent(id=agent_id, name="Legacy History Agent"))
    task = task_manager.create_task(TaskCreate(
        title="Legacy history sanitization",
        agent_id=agent_id,
    ))
    execution_id = execution_history.create(task.id, agent_id)

    try:
        with database.connect() as conn:
            conn.execute(
                """
                UPDATE execution_history
                SET status = 'failed',
                    error = ?,
                    completed_at = ?
                WHERE id = ?
                """,
                (
                    "Legacy executor error api_key=legacy-private-value",
                    datetime.now(timezone.utc).isoformat(),
                    execution_id,
                ),
            )

        by_task = execution_history.get_by_task(task.id)
        by_agent = execution_history.get_by_agent(agent_id)

        assert "legacy-private-value" not in by_task[0]["error"]
        assert "legacy-private-value" not in by_agent[0]["error"]
        assert "[REDACTED]" in by_task[0]["error"]
    finally:
        with database.connect() as conn:
            conn.execute(
                "DELETE FROM execution_history WHERE task_id = ?",
                (task.id,),
            )
        task_manager.delete_task(task.id)
        with registry._connect() as conn:
            conn.execute("DELETE FROM agents WHERE id = ?", (agent_id,))
