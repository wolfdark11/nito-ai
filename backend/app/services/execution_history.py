import json
import sqlite3

from datetime import datetime, timezone

from app.core.database import database
from app.core.error_sanitizer import sanitize_error_message


class ExecutionHistory:

    def create(self, task_id: str, agent_id: str) -> int:
        started_at = datetime.now(timezone.utc).isoformat()
        try:
            with database.connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO execution_history (
                        task_id, agent_id, status, started_at
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (task_id, agent_id, "running", started_at)
                )
                return cursor.lastrowid
        except sqlite3.IntegrityError as exc:
            raise ValueError("Invalid task_id or agent_id") from exc

    def complete(self, execution_id: int, result: dict) -> bool:
        completed_at = datetime.now(timezone.utc).isoformat()
        with database.connect() as conn:
            cursor = conn.execute(
                """
                UPDATE execution_history
                SET status = ?, result = ?, completed_at = ?
                WHERE id = ? AND status = 'running'
                """,
                ("completed", json.dumps(result), completed_at, execution_id)
            )
            return cursor.rowcount == 1

    def fail(self, execution_id: int, error: str) -> bool:
        completed_at = datetime.now(timezone.utc).isoformat()
        with database.connect() as conn:
            cursor = conn.execute(
                """
                UPDATE execution_history
                SET status = ?, error = ?, completed_at = ?
                WHERE id = ? AND status = 'running'
                """,
                ("failed", sanitize_error_message(error), completed_at, execution_id)
            )
            return cursor.rowcount == 1

    def complete_task_execution(self, task_id: str, execution_id: int, result: dict) -> bool:
        completed_at = datetime.now(timezone.utc).isoformat()
        serialized_result = json.dumps(result)
        with database.connect() as conn:
            task_cursor = conn.execute(
                """
                UPDATE tasks
                SET status = 'completed', result = ?, completed_at = ?
                WHERE id = ? AND status = 'running'
                """,
                (serialized_result, completed_at, task_id)
            )
            history_cursor = conn.execute(
                """
                UPDATE execution_history
                SET status = 'completed', result = ?, completed_at = ?
                WHERE id = ? AND task_id = ? AND status = 'running'
                """,
                (serialized_result, completed_at, execution_id, task_id)
            )
            if task_cursor.rowcount != 1 or history_cursor.rowcount != 1:
                raise RuntimeError("Task or execution history is no longer running")
        return True

    def fail_task_execution(self, task_id: str, execution_id: int, error: str) -> bool:
        completed_at = datetime.now(timezone.utc).isoformat()
        with database.connect() as conn:
            task_cursor = conn.execute(
                """
                UPDATE tasks
                SET status = 'failed', error = ?, completed_at = ?
                WHERE id = ? AND status IN ('queued', 'running')
                """,
                (sanitize_error_message(error), completed_at, task_id)
            )
            history_cursor = conn.execute(
                """
                UPDATE execution_history
                SET status = 'failed', error = ?, completed_at = ?
                WHERE id = ? AND task_id = ? AND status = 'running'
                """,
                (sanitize_error_message(error), completed_at, execution_id, task_id)
            )
            if task_cursor.rowcount != 1 or history_cursor.rowcount != 1:
                raise RuntimeError("Task or execution history is no longer active")
        return True

    def cancel_task_execution(self, task_id: str, execution_id: int, reason: str) -> bool:
        completed_at = datetime.now(timezone.utc).isoformat()
        with database.connect() as conn:
            task_cursor = conn.execute(
                """
                UPDATE tasks
                SET status = 'cancelled', error = ?, completed_at = ?
                WHERE id = ? AND status = 'running'
                """,
                (sanitize_error_message(reason), completed_at, task_id)
            )
            history_cursor = conn.execute(
                """
                UPDATE execution_history
                SET status = 'cancelled', error = ?, completed_at = ?
                WHERE id = ? AND task_id = ? AND status = 'running'
                """,
                (sanitize_error_message(reason), completed_at, execution_id, task_id)
            )
            if task_cursor.rowcount != 1 or history_cursor.rowcount != 1:
                raise RuntimeError("Task or execution history is no longer running")
        return True

    def recover_interrupted_task(self, task_id: str, error: str) -> int:
        completed_at = datetime.now(timezone.utc).isoformat()
        with database.connect() as conn:
            task_cursor = conn.execute(
                """
                UPDATE tasks
                SET status = 'failed', error = ?, completed_at = ?
                WHERE id = ? AND status = 'running'
                """,
                (sanitize_error_message(error), completed_at, task_id)
            )
            conn.execute(
                """
                UPDATE execution_history
                SET status = 'failed', error = ?, completed_at = ?
                WHERE task_id = ? AND status = 'running'
                """,
                (sanitize_error_message(error), completed_at, task_id)
            )
            return task_cursor.rowcount

    def get_by_agent(
        self,
        agent_id: str,
        *,
        limit: int = 50,
        before_id: int | None = None,
    ) -> list[dict]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Execution history limit must be between 1 and 100")
        if before_id is not None and (
            isinstance(before_id, bool) or before_id < 1
        ):
            raise ValueError("before_id must be a positive integer")

        query = """
            SELECT *
            FROM execution_history
            WHERE agent_id = ?
        """
        parameters: list[int | str] = [agent_id]
        if before_id is not None:
            query += " AND id < ?"
            parameters.append(before_id)
        query += " ORDER BY id DESC LIMIT ?"
        parameters.append(limit)

        with database.connect() as conn:
            rows = conn.execute(query, parameters).fetchall()

        records = []
        for row in rows:
            record = dict(row)
            record["started_at"] = datetime.fromisoformat(record["started_at"])
            record["completed_at"] = (
                datetime.fromisoformat(record["completed_at"])
                if record["completed_at"] is not None
                else None
            )
            record["result"] = (
                json.loads(record["result"])
                if record["result"] is not None
                else None
            )
            record["error"] = (
                sanitize_error_message(record["error"])
                if record["error"] is not None
                else None
            )
            records.append(record)
        return records

    def get_by_task(
        self,
        task_id: str,
        *,
        limit: int = 50,
        before_id: int | None = None,
    ) -> list[dict]:
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Execution history limit must be between 1 and 100")
        if before_id is not None and (
            isinstance(before_id, bool) or before_id < 1
        ):
            raise ValueError("before_id must be a positive integer")

        query = """
            SELECT *
            FROM execution_history
            WHERE task_id = ?
        """
        parameters: list[int | str] = [task_id]
        if before_id is not None:
            query += " AND id < ?"
            parameters.append(before_id)
        query += " ORDER BY id DESC LIMIT ?"
        parameters.append(limit)

        with database.connect() as conn:
            rows = conn.execute(query, parameters).fetchall()

        records = []
        for row in rows:
            record = dict(row)
            record["started_at"] = datetime.fromisoformat(record["started_at"])
            record["completed_at"] = (
                datetime.fromisoformat(record["completed_at"])
                if record["completed_at"] is not None
                else None
            )
            record["result"] = (
                json.loads(record["result"])
                if record["result"] is not None
                else None
            )
            record["error"] = (
                sanitize_error_message(record["error"])
                if record["error"] is not None
                else None
            )
            records.append(record)
        return records



execution_history = ExecutionHistory()
